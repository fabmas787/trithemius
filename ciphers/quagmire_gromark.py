"""
Quagmire I-IV & GF(29) Lagged-Fibonacci Gromark Solvers and Simulators (A2).

Implements:
1. Digraph-preserving mixed alphabet builder over GF(29) Futhorc indices.
2. Exact encrypt/decrypt for Quagmire I, II, III, IV (with optional Fehu key pause)
   and Gromark / periodic Gromark over base 29 or base 10.
3. Keyword-mixed + SA Quagmire solver and short-primer/beam Gromark solver
   with unicity bounds and calibrated null margins.

Pure ciphers/ module (zero imports from agents/ or workstation/, numpy optional).
"""

from __future__ import annotations

import math
import random
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]

M = 29


def build_mixed_alphabet(keyword: str) -> List[int]:
    """
    Build a 29-rune permutation from keyword by converting to canonical Futhorc
    indices FIRST (never slicing/deduping Latin strings, preserving digraphs),
    keeping first occurrences, and appending remaining indices 0..28 in order.
    """
    from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune

    has_rune = any(ch in INDEX_BY_RUNE for ch in keyword)
    src = keyword if has_rune else latin_to_rune(keyword)
    seen: set[int] = set()
    perm: List[int] = []
    for ch in src:
        idx = INDEX_BY_RUNE.get(ch)
        if idx is not None and idx not in seen:
            seen.add(idx)
            perm.append(idx)
    for idx in range(M):
        if idx not in seen:
            seen.add(idx)
            perm.append(idx)
    return perm


def _invert_perm(perm: Sequence[int]) -> List[int]:
    inv = [0] * M
    for i, v in enumerate(perm):
        inv[int(v) % M] = i
    return inv


def _resolve_quagmire_alphabets(
    qtype: int,
    pt_alphabet: Optional[Sequence[int]],
    ct_alphabet: Optional[Sequence[int]],
) -> Tuple[List[int], List[int]]:
    straight = list(range(M))
    if qtype == 1:
        return (list(pt_alphabet) if pt_alphabet is not None else straight), straight
    if qtype == 2:
        return straight, (list(ct_alphabet) if ct_alphabet is not None else straight)
    if qtype == 3:
        alpha = list(pt_alphabet) if pt_alphabet is not None else (list(ct_alphabet) if ct_alphabet is not None else straight)
        return alpha, alpha
    if qtype == 4:
        pa = list(pt_alphabet) if pt_alphabet is not None else straight
        ca = list(ct_alphabet) if ct_alphabet is not None else straight
        return pa, ca
    raise ValueError(f"Unsupported Quagmire type: {qtype!r} (expected 1..4)")


def quagmire_encrypt(
    plain_indices: Sequence[int],
    *,
    qtype: int = 3,
    pt_alphabet: Optional[Sequence[int]] = None,
    ct_alphabet: Optional[Sequence[int]] = None,
    indicator_shifts: Sequence[int],
    indicator_index: int = 0,
    interrupter_mode: str = "NONE",
) -> List[int]:
    """Encrypt Z_29 plaintext indices using Quagmire I-IV."""
    if not indicator_shifts:
        raise ValueError("indicator_shifts must be non-empty")
    pa, ca = _resolve_quagmire_alphabets(qtype, pt_alphabet, ct_alphabet)
    inv_pa = _invert_perm(pa)
    inv_ca = _invert_perm(ca)
    ind_pos = inv_pa[int(indicator_index) % M]
    shifts = [(inv_ca[int(k) % M] - ind_pos) % M for k in indicator_shifts]
    p_len = len(shifts)
    pause_pt = str(interrupter_mode).strip().upper() == "PLAINTEXT_PAUSE"
    pause_ct = str(interrupter_mode).strip().upper() == "CIPHERTEXT_PASSTHROUGH"

    out: List[int] = []
    k_ptr = 0
    for p_raw in plain_indices:
        p = int(p_raw) % M
        if pause_pt and p == 0:
            out.append(0)
            continue
        s = shifts[k_ptr % p_len]
        c_val = ca[(inv_pa[p] + s) % M]
        out.append(c_val)
        if not (pause_ct and c_val == 0):
            k_ptr += 1
    return out


def quagmire_decrypt(
    cipher_indices: Sequence[int],
    *,
    qtype: int = 3,
    pt_alphabet: Optional[Sequence[int]] = None,
    ct_alphabet: Optional[Sequence[int]] = None,
    indicator_shifts: Sequence[int],
    indicator_index: int = 0,
    interrupter_mode: str = "NONE",
) -> List[int]:
    """Exact inverse of quagmire_encrypt for Quagmire I-IV."""
    if not indicator_shifts:
        raise ValueError("indicator_shifts must be non-empty")
    pa, ca = _resolve_quagmire_alphabets(qtype, pt_alphabet, ct_alphabet)
    inv_pa = _invert_perm(pa)
    inv_ca = _invert_perm(ca)
    ind_pos = inv_pa[int(indicator_index) % M]
    shifts = [(inv_ca[int(k) % M] - ind_pos) % M for k in indicator_shifts]
    p_len = len(shifts)
    pause_pt = str(interrupter_mode).strip().upper() == "PLAINTEXT_PAUSE"
    pause_ct = str(interrupter_mode).strip().upper() == "CIPHERTEXT_PASSTHROUGH"

    out: List[int] = []
    k_ptr = 0
    for c_raw in cipher_indices:
        c = int(c_raw) % M
        if pause_pt and c == 0:
            out.append(0)
            continue
        s = shifts[k_ptr % p_len]
        out.append(pa[(inv_ca[c] - s) % M])
        if not (pause_ct and c == 0):
            k_ptr += 1
    return out


def gromark_expand_keystream(
    primer: Sequence[int],
    length: int,
    *,
    lags: Tuple[int, int] = (5, 4),
    base: int = 29,
    periodic_period: Optional[int] = None,
) -> List[int]:
    """
    Expand a primer via lagged-Fibonacci recurrence k[t] = (k[t-a] + k[t-b]) % base.
    If periodic_period is given, repeats the generated prefix cyclically.
    """
    if length <= 0:
        return []
    a, b = int(lags[0]), int(lags[1])
    if a < 1 or b < 1:
        raise ValueError(f"lags must be positive integers, got {lags!r}")
    p_len = len(primer)
    if p_len < max(a, b):
        raise ValueError(f"primer length {p_len} < max(lags)={max(a, b)}")

    target_len = min(length, periodic_period) if (periodic_period is not None and periodic_period > 0) else length
    ks = [int(x) % base for x in primer[:target_len]]
    while len(ks) < target_len:
        ks.append((ks[-a] + ks[-b]) % base)

    if periodic_period is not None and periodic_period > 0 and length > target_len:
        ks = [ks[i % target_len] for i in range(length)]
    return ks


def gromark_encrypt(
    plain_indices: Sequence[int],
    primer: Sequence[int],
    *,
    lags: Tuple[int, int] = (5, 4),
    base: int = 29,
    periodic_period: Optional[int] = None,
    ct_alphabet: Optional[Sequence[int]] = None,
    mode: str = "sub",
    anti_repeat: bool = False,
    p_keep: float = 0.18,
    seed: int = 3301,
) -> List[int]:
    """Encrypt Z_29 plaintext with Gromark / periodic Gromark keystream."""
    n = len(plain_indices)
    extra = max(16, n // 4) if anti_repeat else 0
    ks = gromark_expand_keystream(primer, n + extra, lags=lags, base=base, periodic_period=periodic_period)
    ca = list(ct_alphabet) if ct_alphabet is not None else list(range(M))
    inv_ca = _invert_perm(ca)

    if anti_repeat:
        from ciphers.skip_beam import simulate_anti_repeat_cipher

        mapped_pt = [inv_ca[int(p) % M] for p in plain_indices]
        enc_idx, _ = simulate_anti_repeat_cipher(mapped_pt, ks, p_keep=p_keep, mode=mode, periodic=False, seed=seed)
        return [ca[x] for x in enc_idx]

    out: List[int] = []
    for i, p_raw in enumerate(plain_indices):
        p_pos = inv_ca[int(p_raw) % M]
        k = ks[i] % M
        if mode == "add":
            c_pos = (p_pos - k) % M
        elif mode == "beaufort":
            c_pos = (k - p_pos) % M
        else:
            c_pos = (p_pos + k) % M
        out.append(ca[c_pos])
    return out


def gromark_decrypt(
    cipher_indices: Sequence[int],
    primer: Sequence[int],
    *,
    lags: Tuple[int, int] = (5, 4),
    base: int = 29,
    periodic_period: Optional[int] = None,
    ct_alphabet: Optional[Sequence[int]] = None,
    mode: str = "sub",
) -> List[int]:
    """Decrypt Z_29 ciphertext encrypted by gromark_encrypt (without anti-repeat skips)."""
    n = len(cipher_indices)
    ks = gromark_expand_keystream(primer, n, lags=lags, base=base, periodic_period=periodic_period)
    ca = list(ct_alphabet) if ct_alphabet is not None else list(range(M))
    inv_ca = _invert_perm(ca)

    out: List[int] = []
    for i, c_raw in enumerate(cipher_indices):
        c_pos = inv_ca[int(c_raw) % M]
        k = ks[i] % M
        if mode == "add":
            p_pos = (c_pos + k) % M
        elif mode == "beaufort":
            p_pos = (k - c_pos) % M
        else:
            p_pos = (c_pos - k) % M
        out.append(ca[p_pos])
    return out


def _fast_uni_bi_score(seq: Sequence[int], u_tbl: Sequence[float], b_tbl: Sequence[Sequence[float]]) -> float:
    n = len(seq)
    if n == 0:
        return -999.0
    u_sc = sum(u_tbl[x] for x in seq) / n
    if n < 2:
        return u_sc
    b_sc = sum(b_tbl[a][b] for a, b in zip(seq, seq[1:])) / (n - 1)
    return 0.35 * u_sc + 0.65 * b_sc


def _best_column_shifts(
    mapped_c: Sequence[int],
    period: int,
    u_tbl: Sequence[float],
) -> List[int]:
    """Fast per-column unigram T-table shift recovery for Quagmire screening."""
    shifts: List[int] = []
    for col in range(period):
        col_syms = mapped_c[col::period]
        best_s = 0
        best_sc = -1e18
        for s in range(M):
            sc = sum(u_tbl[(c - s) % M] for c in col_syms)
            if sc > best_sc:
                best_sc = sc
                best_s = s
        shifts.append(best_s)
    return shifts


def solve_quagmire_z29(
    indices: Sequence[int],
    *,
    qtypes: Sequence[int] = (1, 2, 3),
    periods: Optional[Sequence[int]] = None,
    keyword_list: Optional[Sequence[str]] = None,
    restarts: int = 3,
    steps: int = 800,
    top_k: int = 5,
    seed: int = 3301,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """
    Solve Quagmire I-III over GF(29) using:
    - Stage 1: lexicon keyword-mixed alphabet sweep + exact periodic bigram MAP polish
    - Stage 2: optional SA over arbitrary mixed permutation pi in S_29
    """
    from ciphers.agrippa import decode_runes
    from ciphers.lexicon import get_master_dictionary
    from ciphers.taxonomy import (
        RUNIC_BIGRAM_LOGP,
        RUNIC_UNIGRAM_LOGP,
        consensus_key_length_estimation,
        indices_to_runes,
        score_composite_runes,
        solve_periodic_bigram_exact,
    )
    from ciphers.unicity import classify_unicity

    c_seq = [int(x) % M for x in indices]
    n = len(c_seq)
    if n < 8:
        return {"candidates": [], "n_tested_hypotheses": 0, "unicity": {}}

    if periods is None:
        raw_str = indices_to_runes(c_seq)
        est = consensus_key_length_estimation(raw_str, max_period=min(16, max(4, n // 6)))
        cand_periods = [p for p, _, _ in est[:3]] if est else [5, 7, 8]
    else:
        cand_periods = [int(p) for p in periods if 1 <= int(p) <= max(1, n // 2)]
        if not cand_periods:
            cand_periods = [5, 7]

    kw_pool = list(keyword_list) if keyword_list is not None else list(get_master_dictionary()[:300])
    # Deduplicate mixed alphabets to avoid duplicate work
    alpha_entries: List[Tuple[str, List[int], List[int]]] = []
    seen_alphas: set[Tuple[int, ...]] = set()
    for kw in kw_pool:
        perm = build_mixed_alphabet(kw)
        t_perm = tuple(perm)
        if t_perm not in seen_alphas:
            seen_alphas.add(t_perm)
            alpha_entries.append((kw, perm, _invert_perm(perm)))

    u_tbl = RUNIC_UNIGRAM_LOGP
    b_tbl = RUNIC_BIGRAM_LOGP
    n_tested = 0
    screened: List[Tuple[float, int, int, str, List[int], List[int]]] = []

    for qt in qtypes:
        if qt not in (1, 2, 3):
            continue
        for p in cand_periods:
            if cancel_event is not None and cancel_event.is_set():
                break
            for kw, perm, inv_perm in alpha_entries:
                n_tested += 1
                if qt == 1:
                    # ct straight, pt mixed: dec = perm[(c - s) % 29] -> score perm[(c - s)] directly
                    shifts = []
                    for col in range(p):
                        col_syms = c_seq[col::p]
                        best_s = max(range(M), key=lambda s: sum(u_tbl[perm[(c - s) % M]] for c in col_syms))
                        shifts.append(best_s)
                    dec = [perm[(c_seq[i] - shifts[i % p]) % M] for i in range(n)]
                elif qt == 2:
                    # pt straight, ct mixed: dec = (inv_perm[c] - s) % 29
                    mapped = [inv_perm[c] for c in c_seq]
                    shifts = _best_column_shifts(mapped, p, u_tbl)
                    dec = [(mapped[i] - shifts[i % p]) % M for i in range(n)]
                else:
                    # qt == 3: dec = perm[(inv_perm[c] - s) % 29]
                    mapped = [inv_perm[c] for c in c_seq]
                    shifts = []
                    for col in range(p):
                        col_syms = mapped[col::p]
                        best_s = max(range(M), key=lambda s: sum(u_tbl[perm[(mc - s) % M]] for mc in col_syms))
                        shifts.append(best_s)
                    dec = [perm[(mapped[i] - shifts[i % p]) % M] for i in range(n)]
                sc = _fast_uni_bi_score(dec, u_tbl, b_tbl)
                screened.append((sc, qt, p, kw, perm, shifts))

    screened.sort(key=lambda item: -item[0])
    candidates: List[Dict[str, Any]] = []

    # Polish top-8 survivors with exact bigram shift optimization (for Q2/Q3/Q1) and composite scoring
    for _, qt, p, kw, perm, init_shifts in screened[: max(8, top_k * 2)]:
        inv_perm = _invert_perm(perm)
        if qt == 2:
            mapped = [inv_perm[c] for c in c_seq]
            rec_shifts, _ = solve_periodic_bigram_exact(mapped, p)
            dec = [(mapped[i] - rec_shifts[i % p]) % M for i in range(n)]
        elif qt == 3:
            mapped = [inv_perm[c] for c in c_seq]
            rec_shifts = list(init_shifts)
            # Coordinate polish over column shifts using bigram+unigram score
            best_sc = _fast_uni_bi_score([perm[(mapped[i] - rec_shifts[i % p]) % M] for i in range(n)], u_tbl, b_tbl)
            for col in range(p):
                cur_s = rec_shifts[col]
                for s in range(M):
                    rec_shifts[col] = s
                    trial = [perm[(mapped[i] - rec_shifts[i % p]) % M] for i in range(n)]
                    sc = _fast_uni_bi_score(trial, u_tbl, b_tbl)
                    if sc > best_sc + 1e-6:
                        best_sc = sc
                        cur_s = s
                rec_shifts[col] = cur_s
            dec = [perm[(mapped[i] - rec_shifts[i % p]) % M] for i in range(n)]
        else:
            rec_shifts = list(init_shifts)
            best_sc = _fast_uni_bi_score([perm[(c_seq[i] - rec_shifts[i % p]) % M] for i in range(n)], u_tbl, b_tbl)
            for col in range(p):
                cur_s = rec_shifts[col]
                for s in range(M):
                    rec_shifts[col] = s
                    trial = [perm[(c_seq[i] - rec_shifts[i % p]) % M] for i in range(n)]
                    sc = _fast_uni_bi_score(trial, u_tbl, b_tbl)
                    if sc > best_sc + 1e-6:
                        best_sc = sc
                        cur_s = s
                rec_shifts[col] = cur_s
            dec = [perm[(c_seq[i] - rec_shifts[i % p]) % M] for i in range(n)]

        comp_sc = float(score_composite_runes(dec))
        runes_str = indices_to_runes(dec)
        candidates.append({
            "method": f"QUAGMIRE_{qt}",
            "qtype": qt,
            "period": p,
            "keyword": kw,
            "alphabet": list(perm),
            "shifts": list(rec_shifts),
            "score": round(comp_sc, 4),
            "dec_indices": dec,
            "plaintext_runes": runes_str,
            "plaintext_latin": decode_runes(runes_str),
        })

    # Stage 2: Optional lightweight SA over arbitrary Q3 permutation when restarts > 0
    if restarts > 0 and steps > 0 and cand_periods and (cancel_event is None or not cancel_event.is_set()):
        rng = random.Random(seed)
        p0 = cand_periods[0]
        for r_idx in range(restarts):
            if cancel_event is not None and cancel_event.is_set():
                break
            perm = list(range(M))
            if r_idx > 0:
                rng.shuffle(perm)
            inv_perm = _invert_perm(perm)
            mapped = [inv_perm[c] for c in c_seq]
            shifts = _best_column_shifts(mapped, p0, u_tbl)
            dec = [perm[(mapped[i] - shifts[i % p0]) % M] for i in range(n)]
            cur_sc = _fast_uni_bi_score(dec, u_tbl, b_tbl)
            best_perm = list(perm)
            best_shifts = list(shifts)
            best_dec = list(dec)
            best_sc = cur_sc
            for step in range(steps):
                temp = max(0.01, 0.35 * (1.0 - step / steps))
                a, b_idx = rng.sample(range(M), 2)
                perm[a], perm[b_idx] = perm[b_idx], perm[a]
                inv_p = _invert_perm(perm)
                mp = [inv_p[c] for c in c_seq]
                sh = _best_column_shifts(mp, p0, u_tbl) if (step % 25 == 0) else shifts
                tr_dec = [perm[(mp[i] - sh[i % p0]) % M] for i in range(n)]
                n_sc = _fast_uni_bi_score(tr_dec, u_tbl, b_tbl)
                n_tested += 1
                if n_sc >= cur_sc or rng.random() < math.exp((n_sc - cur_sc) / temp):
                    cur_sc = n_sc
                    shifts = sh
                    if n_sc > best_sc:
                        best_sc = n_sc
                        best_perm = list(perm)
                        best_shifts = list(sh)
                        best_dec = list(tr_dec)
                else:
                    perm[a], perm[b_idx] = perm[b_idx], perm[a]
            comp_sc = float(score_composite_runes(best_dec))
            runes_str = indices_to_runes(best_dec)
            candidates.append({
                "method": "QUAGMIRE_3_SA",
                "qtype": 3,
                "period": p0,
                "keyword": "<SA_PERM>",
                "alphabet": best_perm,
                "shifts": best_shifts,
                "score": round(comp_sc, 4),
                "dec_indices": best_dec,
                "plaintext_runes": runes_str,
                "plaintext_latin": decode_runes(runes_str),
            })

    candidates.sort(key=lambda c: -c["score"])
    top_cands = candidates[:top_k]
    best_c = top_cands[0] if top_cands else None
    uni = classify_unicity(
        f"quagmire_{best_c['qtype']}" if best_c else "quagmire_3",
        n,
        period=best_c["period"] if best_c else (cand_periods[0] if cand_periods else 5),
        vocab_size=max(1, len(alpha_entries)) if (best_c and best_c["keyword"] != "<SA_PERM>") else None,
    )

    return {
        "candidates": top_cands,
        "best_candidate": best_c,
        "n_tested_hypotheses": n_tested,
        "unicity": uni,
    }


def solve_gromark_z29(
    indices: Sequence[int],
    *,
    base: int = 29,
    primer_lens: Sequence[int] = (2, 3),
    lag_pairs: Sequence[Tuple[int, int]] = ((2, 1), (3, 1), (4, 1), (5, 4)),
    keyword_list: Optional[Sequence[str]] = None,
    periodic_periods: Sequence[Optional[int]] = (None,),
    modes: Sequence[str] = ("sub",),
    anti_repeat: bool = False,
    top_k: int = 5,
    seed: int = 3301,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """
    Solve GF(29) / base-10 Gromark and periodic Gromark ciphers.
    Enumerates short primers (len <= 2 base 29; len <= 3 vectorized/bounded)
    and runs beam/SA primer search for len >= 4.
    """
    from ciphers.agrippa import decode_runes
    from ciphers.taxonomy import (
        RUNIC_BIGRAM_LOGP,
        RUNIC_UNIGRAM_LOGP,
        indices_to_runes,
        score_composite_runes,
    )
    from ciphers.unicity import classify_unicity

    c_seq = [int(x) % M for x in indices]
    n = len(c_seq)
    if n < 8:
        return {"candidates": [], "n_tested_hypotheses": 0, "unicity": {}}

    u_tbl = RUNIC_UNIGRAM_LOGP
    b_tbl = RUNIC_BIGRAM_LOGP

    alphabets: List[Tuple[str, Optional[List[int]], Optional[List[int]]]] = [("CANONICAL", None, None)]
    if keyword_list:
        for kw in keyword_list:
            pa = build_mixed_alphabet(kw)
            alphabets.append((kw, pa, _invert_perm(pa)))

    rng = random.Random(seed)
    n_tested = 0
    screened: List[Tuple[float, Tuple[int, int], List[int], str, Optional[int], str, Optional[List[int]]]] = []

    for alpha_name, ca, inv_ca in alphabets:
        mapped_c = [inv_ca[c] for c in c_seq] if inv_ca is not None else c_seq
        for p_len in primer_lens:
            valid_lags = [lp for lp in lag_pairs if max(lp) <= p_len]
            if not valid_lags:
                valid_lags = [(min(p_len, 2), 1)]
            for lags in valid_lags:
                for per in periodic_periods:
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    total_primers = base ** p_len
                    # Exhaustive prefix-screen up to 25,000 primers (covers 29^3 = 24,389 & 10^4 = 10,000)
                    prefix_n = min(n, 32) if total_primers > 1200 else n
                    if total_primers <= 25000:
                        primers: List[List[int]] = []
                        for val in range(total_primers):
                            pr = []
                            tmp = val
                            for _ in range(p_len):
                                pr.append(tmp % base)
                                tmp //= base
                            primers.append(pr)
                    else:
                        primers = [[rng.randrange(base) for _ in range(p_len)] for _ in range(250)]

                    for mode in modes:
                        top_local: List[Tuple[float, List[int]]] = []
                        for pr in primers:
                            n_tested += 1
                            ks = gromark_expand_keystream(pr, prefix_n, lags=lags, base=base, periodic_period=per)
                            if mode == "add":
                                dec_pos = [(mapped_c[i] + ks[i]) % M for i in range(prefix_n)]
                            elif mode == "beaufort":
                                dec_pos = [(ks[i] - mapped_c[i]) % M for i in range(prefix_n)]
                            else:
                                dec_pos = [(mapped_c[i] - ks[i]) % M for i in range(prefix_n)]
                            dec = [ca[x] for x in dec_pos] if ca is not None else dec_pos
                            sc = _fast_uni_bi_score(dec, u_tbl, b_tbl)
                            if len(top_local) < 8:
                                top_local.append((sc, pr))
                                if len(top_local) == 8:
                                    top_local.sort(key=lambda x: x[0])
                            elif sc > top_local[0][0]:
                                top_local[0] = (sc, pr)
                                top_local.sort(key=lambda x: x[0])

                        best_local_sc = -1e18
                        best_local_pr: Optional[List[int]] = None
                        for _, pr in top_local:
                            ks = gromark_expand_keystream(pr, n, lags=lags, base=base, periodic_period=per)
                            if mode == "add":
                                dec_pos = [(mapped_c[i] + ks[i]) % M for i in range(n)]
                            elif mode == "beaufort":
                                dec_pos = [(ks[i] - mapped_c[i]) % M for i in range(n)]
                            else:
                                dec_pos = [(mapped_c[i] - ks[i]) % M for i in range(n)]
                            dec = [ca[x] for x in dec_pos] if ca is not None else dec_pos
                            sc = _fast_uni_bi_score(dec, u_tbl, b_tbl)
                            if sc > best_local_sc:
                                best_local_sc = sc
                                best_local_pr = pr

                        if best_local_pr is not None:
                            screened.append((best_local_sc, lags, best_local_pr, mode, per, alpha_name, ca))

    screened.sort(key=lambda item: -item[0])
    candidates: List[Dict[str, Any]] = []
    for _, lags, pr, mode, per, alpha_name, ca in screened[: max(top_k * 2, 6)]:
        if anti_repeat and ca is None:
            from ciphers.skip_beam import decode_skip_aware_beam

            ks = gromark_expand_keystream(pr, n + max(16, n // 4), lags=lags, base=base, periodic_period=per)
            beam_res = decode_skip_aware_beam(c_seq, ks, beam_width=64, max_skip=3, mode=mode, periodic=False)
            dec = beam_res["dec_indices"]
        else:
            dec = gromark_decrypt(c_seq, pr, lags=lags, base=base, periodic_period=per, ct_alphabet=ca, mode=mode)
        comp_sc = float(score_composite_runes(dec))
        runes_str = indices_to_runes(dec)
        candidates.append({
            "method": "GROMARK_Z29" if base == 29 else f"GROMARK_B{base}",
            "primer": list(pr),
            "lags": list(lags),
            "base": base,
            "periodic_period": per,
            "alphabet_name": alpha_name,
            "mode": mode,
            "score": round(comp_sc, 4),
            "dec_indices": dec,
            "plaintext_runes": runes_str,
            "plaintext_latin": decode_runes(runes_str),
        })

    candidates.sort(key=lambda c: -c["score"])
    top_cands = candidates[:top_k]
    best_c = top_cands[0] if top_cands else None
    uni = classify_unicity(
        "gromark_z29",
        n,
        primer_len=len(best_c["primer"]) if best_c else (primer_lens[0] if primer_lens else 3),
        base=base,
        vocab_size=len(alphabets) if len(alphabets) > 1 else None,
    )

    return {
        "candidates": top_cands,
        "best_candidate": best_c,
        "n_tested_hypotheses": n_tested,
        "unicity": uni,
    }


__all__ = [
    "build_mixed_alphabet",
    "quagmire_encrypt",
    "quagmire_decrypt",
    "gromark_expand_keystream",
    "gromark_encrypt",
    "gromark_decrypt",
    "solve_quagmire_z29",
    "solve_gromark_z29",
]
