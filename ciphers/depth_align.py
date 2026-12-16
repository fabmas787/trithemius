"""
Skip-Tolerant Cross-Page Depth Aligner (B2-Depth).

Detects shared keystreams across multiple ciphertexts even when independent per-page
anti-repeat rejection sampling (p_keep ~ 0.18) or Fehu pauses desynchronize
rigid pairwise offsets:
    (c1_i - c2_j) mod 29 == (p1_i - p2_j) mod 29  (distributed as English diff convolution Q_Delta)

Pure ciphers/ module (zero imports from agents/ or workstation/, numpy optional).
"""

from __future__ import annotations

from collections import defaultdict
import functools
import math
import random
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple

M = 29


@functools.lru_cache(maxsize=16)
def build_english_diff_llr_table(exclude_page_id: Optional[str] = None) -> Tuple[float, ...]:
    """
    Precompute exact LLR(d) = log(Q_Delta(d) / (1/29)) for d in 0..28, where
    Q_Delta(d) = sum_x P(X=x) P(X=(x - d) mod 29) under LOPO-safe archaic English.
    """
    from ciphers.oracle_eval import _get_register_models

    u_logp, _ = _get_register_models(exclude_page_id=exclude_page_id)["en_archaic"]
    probs = [math.exp(x) for x in u_logp]
    tot = sum(probs)
    probs = [p / tot for p in probs]

    u_null = 1.0 / M
    llr: List[float] = []
    for d in range(M):
        q_d = sum(probs[x] * probs[(x - d) % M] for x in range(M))
        llr.append(math.log(max(1e-9, q_d) / u_null))
    return tuple(llr)


def _banded_smith_waterman(
    seq_a: Sequence[int],
    seq_b: Sequence[int],
    llr: Sequence[float],
    delta0: int,
    max_drift: int,
    skip_penalty: float,
    mode: str,
) -> Tuple[float, List[Tuple[int, int]]]:
    """
    Banded Smith-Waterman local alignment around diagonal i - j == delta0
    within | (i - j) - delta0 | <= max_drift.
    Returns (best_score, aligned_pairs).
    """
    na = len(seq_a)
    nb = len(seq_b)
    # dp[(i, j)] = (score, back_op) where i in 0..na, j in 0..nb
    # back_op: 0=stop, 1=diag(i-1,j-1), 2=skip_a(i-1,j), 3=skip_b(i,j-1)
    dp: Dict[Tuple[int, int], float] = {}
    back: Dict[Tuple[int, int], int] = {}

    best_sc = 0.0
    best_cell = (0, 0)
    is_add = mode == "add"

    for i in range(1, na + 1):
        j_lo = max(1, i - delta0 - max_drift)
        j_hi = min(nb, i - delta0 + max_drift)
        if j_lo > j_hi:
            continue
        ai = seq_a[i - 1]
        for j in range(j_lo, j_hi + 1):
            bj = seq_b[j - 1]
            d = (ai + bj) % M if is_add else (ai - bj) % M
            diag_sc = dp.get((i - 1, j - 1), 0.0) + llr[d]
            up_sc = dp.get((i - 1, j), 0.0) + skip_penalty
            left_sc = dp.get((i, j - 1), 0.0) + skip_penalty

            val = 0.0
            op = 0
            if diag_sc > val:
                val = diag_sc
                op = 1
            if up_sc > val:
                val = up_sc
                op = 2
            if left_sc > val:
                val = left_sc
                op = 3

            if val > 0.0:
                dp[(i, j)] = val
                back[(i, j)] = op
                if val > best_sc:
                    best_sc = val
                    best_cell = (i, j)

    pairs: List[Tuple[int, int]] = []
    ci, cj = best_cell
    while ci > 0 and cj > 0:
        op = back.get((ci, cj), 0)
        if op == 0:
            break
        if op == 1:
            pairs.append((ci - 1, cj - 1))
            ci -= 1
            cj -= 1
        elif op == 2:
            ci -= 1
        else:
            cj -= 1
    pairs.reverse()
    return best_sc, pairs


def _coarse_candidate_deltas(
    seq_a: Sequence[int],
    seq_b: Sequence[int],
    llr: Sequence[float],
    min_span: int,
    mode: str,
    top_n: int = 3,
) -> Tuple[List[int], int]:
    """Quickly screen initial offsets delta = i - j using sliding LLR sums."""
    na = len(seq_a)
    nb = len(seq_b)
    is_add = mode == "add"
    req_span = max(min(min_span, min(na, nb)), min(na, nb) // 2)
    lo = -(nb - req_span)
    hi = na - req_span
    scored: List[Tuple[float, int]] = []
    # Step 2 for long pairs to keep screening sub-millisecond
    step = 1 if (hi - lo) <= 250 else 2
    for delta in range(lo, hi + 1, step):
        i_start = max(0, delta)
        i_end = min(na, nb + delta)
        span = i_end - i_start
        if span < req_span:
            continue
        sc = 0.0
        for i in range(i_start, i_end):
            j = i - delta
            d = (seq_a[i] + seq_b[j]) % M if is_add else (seq_a[i] - seq_b[j]) % M
            sc += llr[d]
        scored.append((sc / math.sqrt(span), delta))
    if not scored:
        return [0], 1
    scored.sort(key=lambda x: -x[0])
    deltas = [d for _, d in scored[:top_n]]
    if 0 not in deltas:
        deltas.append(0)
    return deltas, len(scored)


def align_depth_pair(
    seq_a: Sequence[int],
    seq_b: Sequence[int],
    *,
    max_drift: int = 8,
    skip_penalty: float = -1.8,
    min_span: int = 40,
    mode: str = "sub",
    coarse_scan: bool = False,
    n_surrogates: int = 40,
    seed: int = 3301,
    exclude_page_id: Optional[str] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """
    Banded DP depth alignment between two Z_29 ciphertexts, allowing independent
    per-page anti-repeat skips and calibrated against doublet-repaired shuffled nulls.
    """
    from ciphers.taxonomy import _repair_doublet_excess, compute_z_crit

    a = [int(x) % M for x in seq_a]
    b = [int(x) % M for x in seq_b]
    na, nb = len(a), len(b)
    if na < 16 or nb < 16:
        return {
            "length_a": na,
            "length_b": nb,
            "raw_score": 0.0,
            "z_score": 0.0,
            "z_crit": 4.0,
            "is_significant": False,
            "aligned_pairs": [],
            "n_aligned": 0,
        }

    llr = build_english_diff_llr_table(exclude_page_id=exclude_page_id)
    eff_skip = min(skip_penalty, -(max(llr) + 0.35))
    if coarse_scan:
        deltas, n_screened = _coarse_candidate_deltas(a, b, llr, min_span=min_span, mode=mode, top_n=2)
    else:
        deltas, n_screened = [0], 1

    best_sc = -1.0
    best_pairs: List[Tuple[int, int]] = []
    best_delta = 0
    for d0 in deltas:
        sc, pairs = _banded_smith_waterman(a, b, llr, d0, max_drift, eff_skip, mode)
        if sc > best_sc:
            best_sc = sc
            best_pairs = pairs
            best_delta = d0

    # Doublet-repaired surrogate null calibration at the winning delta0 (plus random shift)
    rng = random.Random(seed)
    orig_doublets = sum(1 for x, y in zip(b, b[1:]) if x == y)
    preserve_doublets = (orig_doublets / max(1, nb - 1)) < 0.015
    null_scores: List[float] = []
    buf = list(b)
    for _ in range(max(10, n_surrogates)):
        if cancel_event is not None and cancel_event.is_set():
            break
        rng.shuffle(buf)
        if preserve_doublets:
            _repair_doublet_excess(buf, orig_doublets + 1, rng)
        n_sc, _ = _banded_smith_waterman(a, buf, llr, best_delta, max_drift, eff_skip, mode)
        null_scores.append(n_sc)

    mean_n = sum(null_scores) / max(1, len(null_scores))
    var_n = sum((v - mean_n) ** 2 for v in null_scores) / max(1, len(null_scores) - 1)
    sd_n = math.sqrt(var_n) if var_n > 1e-9 else 0.25
    z_sc = (best_sc - mean_n) / max(0.25, sd_n)
    z_crit = float(compute_z_crit(max(1, n_screened)))

    skips_a = 0
    skips_b = 0
    for (i0, j0), (i1, j1) in zip(best_pairs, best_pairs[1:]):
        if i1 - i0 > 1:
            skips_a += (i1 - i0) - 1
        if j1 - j0 > 1:
            skips_b += (j1 - j0) - 1

    return {
        "length_a": na,
        "length_b": nb,
        "delta0": best_delta,
        "raw_score": round(best_sc, 4),
        "null_mean": round(mean_n, 4),
        "null_std": round(sd_n, 4),
        "z_score": round(z_sc, 4),
        "z_crit": round(z_crit, 4),
        "is_significant": bool(z_sc >= z_crit and len(best_pairs) >= min(min_span, na, nb)),
        "n_aligned": len(best_pairs),
        "skips_a": skips_a,
        "skips_b": skips_b,
        "start_a": best_pairs[0][0] if best_pairs else 0,
        "start_b": best_pairs[0][1] if best_pairs else 0,
        "end_a": best_pairs[-1][0] if best_pairs else 0,
        "end_b": best_pairs[-1][1] if best_pairs else 0,
        "aligned_pairs": best_pairs,
    }


def scan_multi_page_depth(
    pages: Dict[str, Sequence[int]],
    *,
    max_drift: int = 8,
    skip_penalty: float = -1.8,
    min_span: int = 40,
    top_k: int = 10,
    n_surrogates: int = 30,
    seed: int = 3301,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """
    Evaluate pairwise skip-tolerant depth alignment across multiple named pages,
    apply Sidak correction, and detect connected multi-page depth clusters (m >= 3).
    """
    from ciphers.taxonomy import compute_z_crit

    names = sorted(pages.keys())
    pair_rows: List[Dict[str, Any]] = []
    n_pairs = (len(names) * (len(names) - 1)) // 2
    z_crit_global = float(compute_z_crit(max(1, n_pairs)))

    adj: Dict[str, set[str]] = defaultdict(set)
    for idx_i in range(len(names)):
        if cancel_event is not None and cancel_event.is_set():
            break
        for idx_j in range(idx_i + 1, len(names)):
            if cancel_event is not None and cancel_event.is_set():
                break
            na_name, nb_name = names[idx_i], names[idx_j]
            res = align_depth_pair(
                pages[na_name],
                pages[nb_name],
                max_drift=max_drift,
                skip_penalty=skip_penalty,
                min_span=min_span,
                n_surrogates=n_surrogates,
                seed=seed + idx_i * 31 + idx_j,
                cancel_event=cancel_event,
            )
            sig = bool(res["z_score"] >= z_crit_global and res["n_aligned"] >= min(min_span, len(pages[na_name]), len(pages[nb_name])))
            if sig:
                adj[na_name].add(nb_name)
                adj[nb_name].add(na_name)
            pair_rows.append({
                "page_a": na_name,
                "page_b": nb_name,
                "z_score": res["z_score"],
                "z_crit": round(z_crit_global, 4),
                "raw_score": res["raw_score"],
                "n_aligned": res["n_aligned"],
                "skips_a": res["skips_a"],
                "skips_b": res["skips_b"],
                "delta0": res["delta0"],
                "is_significant": sig,
            })

    pair_rows.sort(key=lambda r: (-r["z_score"], -r["n_aligned"]))

    # Connected components of size >= 3
    visited: set[str] = set()
    clusters: List[List[str]] = []
    for node in adj:
        if node in visited:
            continue
        comp: List[str] = []
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            comp.append(cur)
            stack.extend(adj[cur] - visited)
        if len(comp) >= 3:
            clusters.append(sorted(comp))

    return {
        "n_pages": len(names),
        "n_pairs_tested": len(pair_rows),
        "z_crit": round(z_crit_global, 4),
        "significant_count": sum(1 for r in pair_rows if r["is_significant"]),
        "clusters": clusters,
        "pairs": pair_rows[: max(1, top_k)],
    }


__all__ = [
    "build_english_diff_llr_table",
    "align_depth_pair",
    "scan_multi_page_depth",
]
