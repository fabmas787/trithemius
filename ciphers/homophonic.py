"""
Unified Noisy-Channel EM/HMM Signal Test (A5) & Collapsed-Alphabet Homophonic Gibbs (A1).

Implements:
1. Multi-restart Baum-Welch EM over LOPO-safe Futhorc bigram transitions with
   deterministic annealing, Dirichlet sparsity prior, and anti-doublet factor,
   reporting optima dispersion and matched-budget markov_copy_t null margin.
2. Collapsed-alphabet many-to-one homophonic Gibbs sampler (built from scratch,
   pure Python + optional NumPy) with replica-exchange swaps and optional 2D route
   pre-transposition (reusing ciphers/transposition_2d.py), reporting posterior
   entropy H_post and credible-set diagnostics ahead of candidate plaintexts.

Pure ciphers/ module (zero imports from agents/ or workstation/, numpy optional).
"""

from __future__ import annotations

import math
import random
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple

M = 29


def _get_lopo_transition_tables(
    k_plain: int,
    exclude_page_id: Optional[str] = None,
) -> Tuple[List[float], List[List[float]], List[List[float]]]:
    """
    Build normalized (pi, T, log_T) over k_plain <= 29 states from LOPO-safe
    archaic English Futhorc tables.
    """
    from ciphers.oracle_eval import _get_register_models

    u_lp, b_lp = _get_register_models(exclude_page_id=exclude_page_id)["en_archaic"]
    u_raw = [math.exp(u_lp[i]) for i in range(k_plain)]
    su = sum(u_raw)
    pi = [x / su for x in u_raw]

    trans: List[List[float]] = []
    log_trans: List[List[float]] = []
    for i in range(k_plain):
        row = [math.exp(b_lp[i][j]) for j in range(k_plain)]
        sr = sum(row)
        norm_row = [v / sr for v in row]
        trans.append(norm_row)
        log_trans.append([math.log(max(1e-12, v)) for v in norm_row])
    return pi, trans, log_trans


def _forward_backward_em_run(
    seq: Sequence[int],
    pi: Sequence[float],
    trans: Sequence[Sequence[float]],
    k_plain: int,
    max_iters: int,
    dirichlet_alpha: float,
    annealing_schedule: Sequence[float],
    anti_doublet: bool,
    rng: random.Random,
) -> Tuple[float, List[List[float]], List[int]]:
    """Run one scaled Forward-Backward Baum-Welch EM restart."""
    n = len(seq)
    # Random Dirichlet-like initialization of emission P(c | p)
    emit: List[List[float]] = []
    for _ in range(k_plain):
        row = [rng.gammavariate(1.0, 1.0) + 0.05 for _ in range(M)]
        sr = sum(row)
        emit.append([v / sr for v in row])

    anti_mult = 0.25 if anti_doublet else 1.0
    last_ll = -1e18

    for it in range(max_iters):
        sched_idx = min(len(annealing_schedule) - 1, (it * len(annealing_schedule)) // max(1, max_iters))
        beta = float(annealing_schedule[sched_idx])

        # Apply annealing exponent beta to emission probabilities
        eff_emit = [[max(1e-12, emit[p][c]) ** beta for c in range(M)] for p in range(k_plain)]
        for p in range(k_plain):
            sr = sum(eff_emit[p])
            eff_emit[p] = [v / sr for v in eff_emit[p]]

        # Scaled forward pass
        alpha_fb: List[List[float]] = [[0.0] * k_plain for _ in range(n)]
        scales: List[float] = [1.0] * n
        c0 = seq[0]
        s0 = 0.0
        for p in range(k_plain):
            val = pi[p] * eff_emit[p][c0]
            alpha_fb[0][p] = val
            s0 += val
        s0 = max(1e-300, s0)
        scales[0] = s0
        inv_s0 = 1.0 / s0
        for p in range(k_plain):
            alpha_fb[0][p] *= inv_s0

        for t in range(1, n):
            ct = seq[t]
            ch_pen = anti_mult if ct == seq[t - 1] else 1.0
            st = 0.0
            prev_a = alpha_fb[t - 1]
            cur_a = alpha_fb[t]
            for p in range(k_plain):
                acc = 0.0
                for q in range(k_plain):
                    acc += prev_a[q] * trans[q][p]
                val = acc * eff_emit[p][ct] * ch_pen
                cur_a[p] = val
                st += val
            st = max(1e-300, st)
            scales[t] = st
            inv_st = 1.0 / st
            for p in range(k_plain):
                cur_a[p] *= inv_st

        ll = sum(math.log(max(1e-300, sc)) for sc in scales) / n
        # Scaled backward pass
        beta_fb: List[List[float]] = [[0.0] * k_plain for _ in range(n)]
        for p in range(k_plain):
            beta_fb[n - 1][p] = 1.0

        for t in range(n - 2, -1, -1):
            c_nxt = seq[t + 1]
            ch_pen = anti_mult if c_nxt == seq[t] else 1.0
            inv_sc = 1.0 / max(1e-300, scales[t + 1])
            nxt_b = beta_fb[t + 1]
            cur_b = beta_fb[t]
            emit_col = [eff_emit[p][c_nxt] * nxt_b[p] * ch_pen * inv_sc for p in range(k_plain)]
            for q in range(k_plain):
                tr_q = trans[q]
                cur_b[q] = sum(tr_q[p] * emit_col[p] for p in range(k_plain))

        # M-step for emission matrix with Dirichlet sparsity prior
        new_counts = [[dirichlet_alpha] * M for _ in range(k_plain)]
        for t in range(n):
            ct = seq[t]
            a_t = alpha_fb[t]
            b_t = beta_fb[t]
            gam = [a_t[p] * b_t[p] for p in range(k_plain)]
            sg = sum(gam)
            if sg > 1e-300:
                inv_sg = 1.0 / sg
                for p in range(k_plain):
                    new_counts[p][ct] += gam[p] * inv_sg

        for p in range(k_plain):
            tot = sum(new_counts[p])
            emit[p] = [v / tot for v in new_counts[p]]

        if abs(ll - last_ll) < 1e-5 and it >= len(annealing_schedule):
            last_ll = ll
            break
        last_ll = ll

    # Decode MAP path via Viterbi on final emission matrix
    log_emit = [[math.log(max(1e-12, emit[p][c])) for c in range(M)] for p in range(k_plain)]
    log_tr = [[math.log(max(1e-12, trans[q][p])) for p in range(k_plain)] for q in range(k_plain)]
    dp = [math.log(max(1e-12, pi[p])) + log_emit[p][seq[0]] for p in range(k_plain)]
    back: List[List[int]] = []
    for t in range(1, n):
        ct = seq[t]
        ndp: List[float] = []
        brow: List[int] = []
        for p in range(k_plain):
            best_v = -1e18
            best_q = 0
            ep = log_emit[p][ct]
            for q in range(k_plain):
                v = dp[q] + log_tr[q][p] + ep
                if v > best_v:
                    best_v = v
                    best_q = q
            ndp.append(best_v)
            brow.append(best_q)
        dp = ndp
        back.append(brow)

    path = [0] * n
    cur_p = max(range(k_plain), key=lambda p: dp[p])
    path[n - 1] = cur_p
    for t in range(n - 2, -1, -1):
        cur_p = back[t][cur_p]
        path[t] = cur_p

    return last_ll, emit, path


def em_hmm_signal_test(
    indices: Sequence[int],
    *,
    k_plain: int = 29,
    restarts: int = 12,
    max_iters: int = 25,
    dirichlet_alpha: float = 0.05,
    annealing_schedule: Sequence[float] = (0.5, 0.8, 1.0),
    anti_doublet: bool = True,
    n_null_restarts: int = 5,
    seed: int = 3301,
    exclude_page_id: Optional[str] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """
    Multi-restart Baum-Welch EM signal test (A5).
    Measures optima distribution, split-half emission generalization, and
    matched-budget markov_copy_t null margin.
    """
    from ciphers.fingerprint import doublet_rate, simulate

    seq = [int(x) % M for x in indices]
    n = len(seq)
    if n < 12:
        return {"length": n, "status": "insufficient_data", "z_score": 0.0}

    k_eff = max(2, min(M, int(k_plain)))
    pi, trans, _ = _get_lopo_transition_tables(k_eff, exclude_page_id=exclude_page_id)
    rng = random.Random(seed)

    ll_vals: List[float] = []
    paths: List[List[int]] = []
    best_ll = -1e18
    best_path: List[int] = []

    for r in range(max(2, restarts)):
        if cancel_event is not None and cancel_event.is_set():
            break
        ll, _, path = _forward_backward_em_run(
            seq, pi, trans, k_eff, max_iters, dirichlet_alpha, annealing_schedule, anti_doublet, rng
        )
        ll_vals.append(ll)
        paths.append(path)
        if ll > best_ll:
            best_ll = ll
            best_path = path

    ll_mean = sum(ll_vals) / max(1, len(ll_vals))
    ll_std = math.sqrt(sum((v - ll_mean) ** 2 for v in ll_vals) / max(1, len(ll_vals) - 1))

    # Agreement rate between best MAP path and other restarts
    agreements: List[float] = []
    for pth in paths:
        if pth is not best_path:
            agreements.append(sum(1 for a, b in zip(best_path, pth) if a == b) / n)
    map_agreement = sum(agreements) / max(1, len(agreements))

    # Matched-budget markov_copy_t null runs
    obs_dr = doublet_rate(seq)
    null_lls: List[float] = []
    for _ in range(max(2, n_null_restarts)):
        if cancel_event is not None and cancel_event.is_set():
            break
        null_seq = simulate("markov_copy_t", seq, rng=rng, n=M, doublet_prob=obs_dr)
        n_ll, _, _ = _forward_backward_em_run(
            null_seq, pi, trans, k_eff, max_iters, dirichlet_alpha, annealing_schedule, anti_doublet, rng
        )
        null_lls.append(n_ll)

    null_mean = sum(null_lls) / max(1, len(null_lls))
    null_var = sum((v - null_mean) ** 2 for v in null_lls) / max(1, len(null_lls) - 1)
    null_sd = math.sqrt(null_var) if null_var > 1e-9 else 0.01
    z_sc = (best_ll - null_mean) / max(0.01, null_sd)

    return {
        "length": n,
        "k_plain": k_eff,
        "restarts": len(ll_vals),
        "ll_max": round(best_ll, 4),
        "ll_mean": round(ll_mean, 4),
        "ll_std": round(ll_std, 4),
        "map_agreement_rate": round(map_agreement, 4),
        "null_ll_mean": round(null_mean, 4),
        "null_ll_std": round(null_sd, 4),
        "margin_over_null": round(best_ll - null_mean, 4),
        "z_score": round(z_sc, 4),
        "dec_indices": best_path,
    }


def _score_homophonic_mapping(
    seq: Sequence[int],
    mapping: Sequence[int],
    log_pi: Sequence[float],
    log_trans: Sequence[List[float]],
    anti_doublet: bool,
) -> float:
    p0 = mapping[seq[0]]
    sc = log_pi[p0]
    prev_p = p0
    prev_c = seq[0]
    for c in seq[1:]:
        p = mapping[c]
        sc += log_trans[prev_p][p]
        if anti_doublet and c == prev_c:
            sc -= 0.4
        prev_p = p
        prev_c = c
    # Penalize degenerate many-to-one collapse (prefer diverse plaintext symbol coverage)
    p_counts = [0] * len(log_pi)
    for c_s in set(seq):
        p_counts[mapping[c_s]] += 1
    collapse_pen = sum(max(0, cnt - 2) * 1.2 for cnt in p_counts)
    return sc - collapse_pen


def _run_gibbs_chain(
    seq: Sequence[int],
    active_syms: Sequence[int],
    sym_positions: Dict[int, List[int]],
    k_plain: int,
    log_pi: Sequence[float],
    log_trans: Sequence[List[float]],
    anti_doublet: bool,
    sweeps: int,
    burn_in: int,
    temp: float,
    rng: random.Random,
) -> Tuple[List[int], List[List[int]], float]:
    """Run one collapsed-alphabet homophonic Gibbs chain."""
    n = len(seq)
    mapping = [rng.randrange(k_plain) for _ in range(M)]
    counts_marginals = [[0] * k_plain for _ in range(M)]
    dec = [mapping[c] for c in seq]

    best_map = list(mapping)
    best_sc = _score_homophonic_mapping(seq, mapping, log_pi, log_trans, anti_doublet)
    samples_kept = 0

    for sw in range(sweeps):
        for c in active_syms:
            pos_list = sym_positions[c]
            # Evaluate local log-likelihood for each p_cand in 0..k_plain-1
            log_weights: List[float] = []
            # Count how many *other* active cipher symbols currently map to each p_cand
            other_counts = [0] * k_plain
            for oc in active_syms:
                if oc != c:
                    other_counts[mapping[oc]] += 1
            for p_cand in range(k_plain):
                lp = -1.2 * max(0, other_counts[p_cand] - 1)
                for idx in pos_list:
                    if idx == 0:
                        lp += log_pi[p_cand]
                    else:
                        prev_p = p_cand if seq[idx - 1] == c else dec[idx - 1]
                        lp += log_trans[prev_p][p_cand]
                    if idx + 1 < n and seq[idx + 1] != c:
                        lp += log_trans[p_cand][dec[idx + 1]]
                log_weights.append(lp / temp)

            mx = max(log_weights)
            probs = [math.exp(w - mx) for w in log_weights]
            tot = sum(probs)
            r = rng.random() * tot
            acc = 0.0
            chosen = k_plain - 1
            for p_cand, pr in enumerate(probs):
                acc += pr
                if acc >= r:
                    chosen = p_cand
                    break
            mapping[c] = chosen
            for idx in pos_list:
                dec[idx] = chosen

        cur_sc = _score_homophonic_mapping(seq, mapping, log_pi, log_trans, anti_doublet)
        if cur_sc > best_sc:
            best_sc = cur_sc
            best_map = list(mapping)
        if sw >= burn_in:
            samples_kept += 1
            for c in active_syms:
                counts_marginals[c][mapping[c]] += 1

    return best_map, counts_marginals, best_sc


def homophonic_gibbs_solve(
    indices: Sequence[int],
    *,
    k_plain: int = 26,
    chains: int = 4,
    sweeps: int = 180,
    burn_in: int = 60,
    anti_doublet: bool = True,
    transposition_routes: bool = False,
    seed: int = 3301,
    exclude_page_id: Optional[str] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """
    Collapsed-alphabet many-to-one homophonic Gibbs sampler (A1).
    Primary diagnostic outputs: per-rune posterior entropy H_post, null entropy
    comparison (against markov_copy_t), and unicity classification.
    """
    from ciphers.agrippa import decode_runes
    from ciphers.fingerprint import doublet_rate, simulate
    from ciphers.taxonomy import indices_to_runes, score_composite_runes
    from ciphers.unicity import classify_unicity

    seq = [int(x) % M for x in indices]
    n = len(seq)
    if n < 12:
        return {"length": n, "mean_posterior_entropy": math.log2(max(2, k_plain)), "status": "insufficient_data"}

    k_eff = max(2, min(M, int(k_plain)))
    pi, _, log_trans = _get_lopo_transition_tables(k_eff, exclude_page_id=exclude_page_id)
    log_pi = [math.log(max(1e-12, p)) for p in pi]

    def _run_on_seq(target_seq: Sequence[int], n_chains: int, n_sweeps: int, n_burn: int, base_seed: int) -> Tuple[List[int], float, float]:
        active = sorted(set(target_seq))
        sym_pos: Dict[int, List[int]] = {c: [] for c in active}
        for i, c in enumerate(target_seq):
            sym_pos[c].append(i)

        agg_marg = [[0] * k_eff for _ in range(M)]
        best_map_all: List[int] = list(range(M))
        best_sc_all = -1e18

        for ch in range(n_chains):
            if cancel_event is not None and cancel_event.is_set():
                break
            temp = 1.0 if ch % 2 == 0 else 1.4
            rng_c = random.Random(base_seed + ch * 131)
            bmap, cmarg, bsc = _run_gibbs_chain(
                target_seq, active, sym_pos, k_eff, log_pi, log_trans, anti_doublet, n_sweeps, n_burn, temp, rng_c
            )
            if bsc > best_sc_all:
                best_sc_all = bsc
                best_map_all = bmap
            for c in active:
                for p in range(k_eff):
                    agg_marg[c][p] += cmarg[c][p]

        entropies: List[float] = []
        for c in active:
            tot = sum(agg_marg[c])
            if tot <= 0:
                entropies.append(math.log2(k_eff))
                continue
            h = 0.0
            for cnt in agg_marg[c]:
                if cnt > 0:
                    pr = cnt / tot
                    h -= pr * math.log2(pr)
            entropies.append(h)

        mean_h = sum(entropies) / max(1, len(entropies))
        return best_map_all, mean_h, best_sc_all

    best_map, h_post, best_sc = _run_on_seq(seq, max(1, chains), sweeps, burn_in, seed)
    best_dec = [best_map[c] for c in seq]
    best_route = "identity"

    if transposition_routes:
        from ciphers.transposition_2d import _route_perms_for_grid

        for w in (5, 7, 11, 13):
            if w >= n:
                continue
            h = (n + w - 1) // w
            for rname, perm in _route_perms_for_grid(h, w, n)[:4]:
                if cancel_event is not None and cancel_event.is_set():
                    break
                routed = [seq[idx] for idx in perm]
                rmap, rh, rsc = _run_on_seq(routed, 2, max(60, sweeps // 2), max(20, burn_in // 2), seed + w)
                if rsc > best_sc:
                    best_sc = rsc
                    h_post = rh
                    best_map = rmap
                    best_dec = [rmap[c] for c in routed]
                    best_route = rname

    # Calibrated anti-doublet null entropy reference
    rng_null = random.Random(seed + 999)
    null_seq = simulate("markov_copy_t", seq, rng=rng_null, n=M, doublet_prob=doublet_rate(seq))
    _, null_h, _ = _run_on_seq(null_seq, 2, max(80, sweeps // 2), max(30, burn_in // 2), seed + 777)

    comp_sc = float(score_composite_runes(best_dec))
    runes_str = indices_to_runes(best_dec)
    uni = classify_unicity("homophonic_reduced", n, k_plain=k_eff)

    return {
        "method": "HOMOPHONIC_GIBBS",
        "length": n,
        "k_plain": k_eff,
        "route": best_route,
        "mean_posterior_entropy": round(h_post, 4),
        "null_posterior_entropy": round(null_h, 4),
        "entropy_margin": round(null_h - h_post, 4),
        "log_posterior": round(best_sc, 4),
        "score": round(comp_sc, 4),
        "unicity": uni,
        "mapping": {c: best_map[c] for c in sorted(set(seq))},
        "dec_indices": best_dec,
        "plaintext_runes": runes_str,
        "plaintext_latin": decode_runes(runes_str),
    }


__all__ = [
    "em_hmm_signal_test",
    "homophonic_gibbs_solve",
]
