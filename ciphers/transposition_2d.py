"""
2D Geometric & Split Route Transposition Scanner and Lag-Repulsion / Z340 Bigram-IoC Diagnostics.

Addresses post-cipher transposition hypotheses over GF(29) with:
- Unified lag scan (lag 1..max_lag identity rate deficit/excess + lag-bigram IoC)
- Layout-informed widths + Sentinel -1 tail padding (zero dropped runes)
- Diagonal (gcd(dc, W)=1), spiral, L-route, boustrophedon, double columnar,
  Largo 2/3-section horizontal splits, and optional downstream Caesar/Atbash shifts.

Pure ciphers/ module (zero imports from agents/ or workstation/).
"""

from __future__ import annotations

from collections import Counter
import functools
import math
import random
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]

M = 29


@functools.lru_cache(maxsize=1)
def _get_scorers() -> Tuple[Any, Any, Any]:
    from ciphers.taxonomy import RUNIC_BIGRAM_LOGP, RUNIC_UNIGRAM_LOGP, score_composite_runes

    if np is not None:
        from ciphers.taxonomy import RUNIC_BIGRAM_NP, RUNIC_UNIGRAM_NP

        return RUNIC_UNIGRAM_NP, RUNIC_BIGRAM_NP, score_composite_runes
    return RUNIC_UNIGRAM_LOGP, RUNIC_BIGRAM_LOGP, score_composite_runes


def _as_indices(runes: Union[str, Sequence[int]]) -> Tuple[List[int], Optional[str]]:
    if isinstance(runes, str):
        from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune

        has_r = any(ch in INDEX_BY_RUNE for ch in runes)
        src = runes if has_r else latin_to_rune(runes)
        return [INDEX_BY_RUNE[ch] for ch in src if ch in INDEX_BY_RUNE], runes
    return [int(x) % M for x in runes], None


def period_p_repeating_bigram_scan(
    runes: Union[str, Sequence[int]],
    max_p: Optional[int] = None,
    n_perm: int = 40,
    seed: int = 3301,
) -> Dict[str, Any]:
    """
    Scan periods p in [2, max_p] for repeating bigrams at stride p:
    R(p) = sum_b max(0, c_p(b) - 1), and permutation-calibrated Z_R(p).
    """
    seq, _ = _as_indices(runes)
    n = len(seq)
    if n < 8:
        return {"length": n, "periods": [], "max_repeat_bigram_period": None, "max_repeat_bigram_z": 0.0}

    eff_max_p = min(max_p if max_p is not None else min(64, n // 2), n - 2)
    if eff_max_p < 2:
        return {"length": n, "periods": [], "max_repeat_bigram_period": None, "max_repeat_bigram_z": 0.0}
    rng = random.Random(seed)
    perms = [rng.sample(seq, n) for _ in range(max(1, n_perm))]

    def _raw_r(s: Sequence[int], p: int) -> int:
        counts = Counter((s[i], s[i + p]) for i in range(len(s) - p))
        return sum(max(0, c - 1) for c in counts.values())

    rows: List[Dict[str, Any]] = []
    for p in range(2, eff_max_p + 1):
        r_obs = _raw_r(seq, p)
        null_vals = [_raw_r(ps, p) for ps in perms]
        mu = sum(null_vals) / len(null_vals)
        var = sum((x - mu) ** 2 for x in null_vals) / max(1, len(null_vals) - 1)
        sd = math.sqrt(var) if var > 0 else 1e-6
        z_r = (r_obs - mu) / max(1e-6, sd)
        rows.append({"period": p, "r_obs": r_obs, "r_null_mean": round(mu, 4), "z_r": round(z_r, 4)})

    best = max(rows, key=lambda r: (r["z_r"], r["r_obs"]))
    return {
        "length": n,
        "periods": rows,
        "max_repeat_bigram_period": best["period"],
        "max_repeat_bigram_z": best["z_r"],
    }


def lag_repulsion_and_bigram_ic_scan(
    runes: Union[str, Sequence[int]],
    max_lag: int = 64,
) -> Dict[str, Any]:
    """
    Scan lags d in [1, max_lag] for:
    - Identity rate P(c_i == c_{i+d}) and Z-score vs uniform 1/29 (detecting shifted anti-repeat)
    - Lagged pair coincidence rate on (c_i, c_{i+d}) (Z340 period-19 bigram-IoC signature).
    """
    seq, _ = _as_indices(runes)
    n = len(seq)
    if n < 12:
        return {"length": n, "lags": [], "max_bigram_ic_lag": None, "min_repulsion_lag": None}

    p0 = 1.0 / M
    max_d = min(max_lag, n - 4)
    if max_d < 1:
        return {"length": n, "lags": [], "max_bigram_ic_lag": None, "min_repulsion_lag": None}
    rows: List[Dict[str, Any]] = []
    for d in range(1, max_d + 1):
        m_len = n - d
        same = sum(1 for i in range(m_len) if seq[i] == seq[i + d])
        id_rate = same / m_len
        id_sd = math.sqrt(p0 * (1.0 - p0) / m_len)
        id_z = (id_rate - p0) / max(1e-9, id_sd)

        pairs = Counter((seq[i], seq[i + d]) for i in range(m_len))
        denom_bi = m_len * (m_len - 1)
        bi_ioc = sum(v * (v - 1) for v in pairs.values()) / max(1, denom_bi)
        rows.append(
            {
                "lag": d,
                "n_pairs": m_len,
                "identity_rate": round(id_rate, 6),
                "identity_z": round(id_z, 4),
                "bigram_ioc": round(bi_ioc, 7),
                "bigram_ioc_ratio": round(bi_ioc * (M * M), 4),
            }
        )

    best_bi = max(rows, key=lambda r: r["bigram_ioc"])
    min_rep = min(rows, key=lambda r: r["identity_z"])
    rep_scan = period_p_repeating_bigram_scan(seq, max_p=max_lag, n_perm=25, seed=3301)
    return {
        "length": n,
        "lags": rows,
        "max_bigram_ic_lag": best_bi["lag"],
        "max_bigram_ic_ratio": best_bi["bigram_ioc_ratio"],
        "min_repulsion_lag": min_rep["lag"],
        "min_repulsion_z": min_rep["identity_z"],
        "max_repeat_bigram_period": rep_scan["max_repeat_bigram_period"],
        "max_repeat_bigram_z": rep_scan["max_repeat_bigram_z"],
    }


def _route_perms_for_grid(h: int, w: int, n_valid: int) -> List[Tuple[str, List[int]]]:
    """
    Build valid readout index permutations [idx_0, ...] over an H x W grid with
    positions >= n_valid treated as -1 sentinels (strictly skipped).
    """
    if h <= 0 or w <= 0 or n_valid <= 0:
        return []
    routes: List[Tuple[str, List[int]]] = []

    def _add(name: str, coords: List[Tuple[int, int]]) -> None:
        idxs = [r * w + c for (r, c) in coords if 0 <= (r * w + c) < n_valid]
        if len(idxs) == n_valid:
            routes.append((name, idxs))

    # 1. Columnar & Boustrophedon
    _add(f"col_w{w}", [(r, c) for c in range(w) for r in range(h)])
    _add(
        f"col_boust_w{w}",
        [(r if c % 2 == 0 else h - 1 - r, c) for c in range(w) for r in range(h)],
    )
    _add(
        f"row_boust_w{w}",
        [(r, c if r % 2 == 0 else w - 1 - c) for r in range(h) for c in range(w)],
    )

    # 2. Diagonal routes (dr=1 or -1, dc coprime with w)
    coprime_dcs = [dc for dc in range(1, min(w, 6)) if math.gcd(dc, w) == 1]
    for dc in coprime_dcs:
        for dr, label in ((1, "diag"), (-1, "antidiag")):
            coords: List[Tuple[int, int]] = []
            for start_c in range(w):
                r, c = (0 if dr == 1 else h - 1), start_c
                for _ in range(h):
                    coords.append((r, c % w))
                    r += dr
                    c += dc
            _add(f"{label}_dc{dc}_w{w}", coords)

        # Continuous single-step wrap diagonal from (0, 0) if gcd(h, w) == 1
        if math.gcd(h, w) == 1 and dc in (1, 2):
            step_coords = [((t) % h, (dc * t) % w) for t in range(h * w)]
            _add(f"torus_dc{dc}_w{w}", step_coords)

    # 2b. Generalized discrete torus geodesics: lcm(h/gcd(h, dr), w/gcd(w, dc)) == h*w
    for dr in range(1, min(h, 4)):
        for dc in range(1, min(w, 4)):
            if dr == 1 and dc in (1, 2) and math.gcd(h, w) == 1:
                continue
            ord_r = h // math.gcd(h, dr)
            ord_c = w // math.gcd(w, dc)
            if math.lcm(ord_r, ord_c) == h * w:
                geo_coords = [((dr * t) % h, (dc * t) % w) for t in range(h * w)]
                _add(f"torus_dr{dr}_dc{dc}_w{w}", geo_coords)

    # 3. Spiral inward clockwise & concentric perimeter stripping
    sp_coords: List[Tuple[int, int]] = []
    perim_alt_coords: List[Tuple[int, int]] = []
    top, bottom, left, right = 0, h - 1, 0, w - 1
    ring_idx = 0
    while top <= bottom and left <= right:
        ring: List[Tuple[int, int]] = []
        for c in range(left, right + 1):
            ring.append((top, c))
        top += 1
        for r in range(top, bottom + 1):
            ring.append((r, right))
        right -= 1
        if top <= bottom:
            for c in range(right, left - 1, -1):
                ring.append((bottom, c))
            bottom -= 1
        if left <= right:
            for r in range(bottom, top - 1, -1):
                ring.append((r, left))
            left += 1
        sp_coords.extend(ring)
        perim_alt_coords.extend(ring if (ring_idx % 2 == 0) else reversed(ring))
        ring_idx += 1
    _add(f"spiral_cw_w{w}", sp_coords)
    _add(f"spiral_ccw_w{w}", list(reversed(sp_coords)))
    _add(f"perim_alt_w{w}", perim_alt_coords)

    # 4. L-route (peeling top row then left col repeatedly)
    l_coords: List[Tuple[int, int]] = []
    r0, c0 = 0, 0
    while r0 < h and c0 < w:
        for c in range(c0, w):
            l_coords.append((r0, c))
        for r in range(r0 + 1, h):
            l_coords.append((r, c0))
        r0 += 1
        c0 += 1
    _add(f"l_route_w{w}", l_coords)

    return routes


def _invert_perm(perm: Sequence[int]) -> List[int]:
    n = len(perm)
    inv = [0] * n
    for out_i, src_i in enumerate(perm):
        inv[src_i] = out_i
    return inv


def _split_largo_perms(
    h: int,
    w: int,
    n_valid: int,
    max_splits: int,
    include_col_splits: bool = False,
) -> List[Tuple[str, List[int]]]:
    """Generate 2-section and 3-section horizontal split permutations (Largo Hypothesis)."""
    if h < 4 or n_valid < 4 * w:
        return []
    out: List[Tuple[str, List[int]]] = []
    breakpoints_2: List[int] = []
    cand_rows = [r for r in range(2, h - 1)]
    if cand_rows:
        step = max(1, len(cand_rows) // max(1, max_splits))
        breakpoints_2 = cand_rows[::step][:max_splits]
        half = h // 2
        if half not in breakpoints_2 and 2 <= half <= h - 2:
            breakpoints_2.append(half)

    for r_split in breakpoints_2:
        n1 = r_split * w
        n2 = n_valid - n1
        if n2 < w:
            continue
        r1 = _route_perms_for_grid(r_split, w, n1)
        h2 = math.ceil(n2 / w)
        r2 = _route_perms_for_grid(h2, w, n2)
        # Pair identical or mirrored route types cleanly to avoid combinatorial explosion
        r2_map = {name.split("_w")[0]: p for name, p in r2}
        for name1, p1 in r1:
            tag1 = name1.split("_w")[0]
            if tag1 in r2_map:
                p2 = r2_map[tag1]
                combined = p1 + [n1 + idx for idx in p2]
                out.append((f"split2_r{r_split}_{name1}", combined))

    # 3-section horizontal splits around thirds
    if h >= 6:
        b1 = max(2, h // 3)
        b2 = max(b1 + 2, (2 * h) // 3)
        if b2 <= h - 2:
            n1 = b1 * w
            n2 = (b2 - b1) * w
            n3 = n_valid - b2 * w
            if n3 >= w:
                r1_m = {n.split("_w")[0]: p for n, p in _route_perms_for_grid(b1, w, n1)}
                r2_m = {n.split("_w")[0]: p for n, p in _route_perms_for_grid(b2 - b1, w, n2)}
                r3_m = {n.split("_w")[0]: p for n, p in _route_perms_for_grid(math.ceil(n3 / w), w, n3)}
                for tag in r1_m:
                    if tag in r2_m and tag in r3_m:
                        comb = (
                            r1_m[tag]
                            + [n1 + idx for idx in r2_m[tag]]
                            + [n1 + n2 + idx for idx in r3_m[tag]]
                        )
                        out.append((f"split3_r{b1}_{b2}_{tag}_w{w}", comb))

    if include_col_splits and w >= 6 and n_valid == h * w:
        c_half = w // 2
        if c_half >= 2 and (w - c_half) >= 2:
            left_idx = [r * w + c for r in range(h) for c in range(c_half)]
            right_idx = [r * w + c for r in range(h) for c in range(c_half, w)]
            r_left = {n.split("_w")[0]: p for n, p in _route_perms_for_grid(h, c_half, len(left_idx))}
            r_right = {n.split("_w")[0]: p for n, p in _route_perms_for_grid(h, w - c_half, len(right_idx))}
            for tag in r_left:
                if tag in r_right:
                    comb = [left_idx[i] for i in r_left[tag]] + [right_idx[i] for i in r_right[tag]]
                    out.append((f"colsplit_c{c_half}_{tag}_w{w}", comb))
    return out


def sweep_2d_routes_z29(
    runes: Union[str, Sequence[int]],
    widths: Optional[Sequence[int]] = None,
    include_splits: bool = True,
    include_col_splits: bool = False,
    downstream_caesar: bool = False,
    max_split_breakpoints: int = 8,
    top_k: int = 10,
    entropy_reg: float = 0.0,
    cancel_event: Optional[threading.Event] = None,
    progress_callback: Optional[Callable[[Any], None]] = None,
) -> Dict[str, Any]:
    """
    Sweep 2D grid transposition routes (orthogonal, boustrophedon, diagonal, spiral,
    L-route, and Largo 2/3-section horizontal splits) with sentinel -1 padding
    and optional downstream Caesar/Atbash evaluation.
    """
    seq, raw_text = _as_indices(runes)
    n = len(seq)
    if n < 8:
        return {"candidates": [], "n_tested_hypotheses": 0, "widths": [], "cancelled": False}

    base_widths = list(widths) if widths is not None else [13, 15, 17, 19, 21]
    if widths is None and raw_text is not None:
        from ciphers.layout import extract_layout_stream

        ls = extract_layout_stream(raw_text)
        if ls.line_lengths:
            mode_w = Counter(ls.line_lengths).most_common(2)
            for lw, _ in mode_w:
                if 4 <= lw <= max(4, n // 2) and lw not in base_widths:
                    base_widths.append(lw)
    eff_widths = [w for w in dict.fromkeys(base_widths) if 2 <= w < n]

    u_tab, b_tab, score_composite_runes = _get_scorers()
    use_np = np is not None
    seq_arr = np.asarray(seq, dtype=np.int64) if use_np else None
    shifts = np.arange(M, dtype=np.int64)[:, None] if use_np else None

    # Collect unique permutations (both direct readout and inverse writeout)
    seen_perms: set[Any] = set()
    named_perms: List[Tuple[str, List[int]]] = []
    for w in eff_widths:
        h = math.ceil(n / w)
        base_routes = _route_perms_for_grid(h, w, n)
        if include_splits:
            base_routes.extend(
                _split_largo_perms(h, w, n, max_split_breakpoints, include_col_splits=include_col_splits)
            )
        for name, perm in base_routes:
            for suffix, p_cand in (("", perm), ("_inv", _invert_perm(perm))):
                key_obj = np.asarray(p_cand, dtype=np.int32).tobytes() if use_np else tuple(p_cand)
                if key_obj not in seen_perms:
                    seen_perms.add(key_obj)
                    named_perms.append((f"{name}{suffix}", p_cand))

    n_tested = 0
    cancelled = False
    last_emit = time.monotonic()
    candidates: List[Dict[str, Any]] = []
    total_routes = len(named_perms)

    for idx_r, (name, perm) in enumerate(named_perms):
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            break
        if progress_callback is not None:
            now = time.monotonic()
            if now - last_emit >= 0.10:
                last_emit = now
                try:
                    progress_callback({"phase": "transposition_2d", "completed": idx_r, "total": total_routes})
                except Exception:
                    pass

        if use_np and seq_arr is not None:
            cand = seq_arr[perm]
            if not downstream_caesar:
                n_tested += 1
                fast = float(0.30 * u_tab[cand].mean() + 0.70 * b_tab[cand[:-1], cand[1:]].mean())
                candidates.append({"method": name, "shift": 0, "atbash": False, "fast_score": fast, "dec_indices": cand.tolist()})
            else:
                # 29 shifts + 29 Atbash-then-shift in vectorized NumPy
                sub_vars = (cand[None, :] - shifts) % M
                atb_vars = ((28 - cand)[None, :] - shifts) % M
                all_vars = np.concatenate([sub_vars, atb_vars], axis=0)
                n_tested += len(all_vars)
                sc_vec = 0.30 * u_tab[all_vars].mean(axis=1) + 0.70 * b_tab[all_vars[:, :-1], all_vars[:, 1:]].mean(axis=1)
                best_i = int(np.argmax(sc_vec))
                is_atb = best_i >= M
                sh = best_i - M if is_atb else best_i
                candidates.append(
                    {
                        "method": name,
                        "shift": int(sh),
                        "atbash": is_atb,
                        "fast_score": float(sc_vec[best_i]),
                        "dec_indices": all_vars[best_i].tolist(),
                    }
                )
        else:
            cand_list = [seq[p] for p in perm]
            n_c = len(cand_list)
            denom_b = max(1, n_c - 1)
            if not downstream_caesar:
                n_tested += 1
                u_m = sum(u_tab[x] for x in cand_list) / n_c
                b_m = sum(b_tab[cand_list[k]][cand_list[k + 1]] for k in range(n_c - 1)) / denom_b if n_c > 1 else 0.0
                fast = float(0.30 * u_m + 0.70 * b_m)
                candidates.append({"method": name, "shift": 0, "atbash": False, "fast_score": fast, "dec_indices": cand_list})
            else:
                best_fast = -1e18
                best_sh = 0
                best_atb = False
                best_vec = cand_list
                for is_atb in (False, True):
                    base_seq = [28 - x for x in cand_list] if is_atb else cand_list
                    for sh in range(M):
                        n_tested += 1
                        vec = [(x - sh) % M for x in base_seq]
                        u_m = sum(u_tab[x] for x in vec) / n_c
                        b_m = sum(b_tab[vec[k]][vec[k + 1]] for k in range(n_c - 1)) / denom_b if n_c > 1 else 0.0
                        sc_val = float(0.30 * u_m + 0.70 * b_m)
                        if sc_val > best_fast:
                            best_fast = sc_val
                            best_sh = sh
                            best_atb = is_atb
                            best_vec = vec
                candidates.append(
                    {
                        "method": name,
                        "shift": best_sh,
                        "atbash": best_atb,
                        "fast_score": best_fast,
                        "dec_indices": best_vec,
                    }
                )

    candidates.sort(key=lambda item: -item["fast_score"])
    shortlist = candidates[: max(top_k * 3, 20)]
    for item in shortlist:
        item["score"] = round(float(score_composite_runes(item["dec_indices"])), 4)
    shortlist.sort(key=lambda item: -item["score"])

    return {
        "candidates": shortlist[:top_k],
        "n_tested_hypotheses": n_tested,
        "widths": eff_widths,
        "cancelled": cancelled,
    }


def multichannel_dft_periodogram(indices: Sequence[int]) -> Dict[str, Any]:
    """
    29-channel binary indicator DFT power spectrum S(f) for f in 0..N-1.
    Reports DC bin f=0 separately; null_baseline = N * (1 - 1/29) applies to non-DC bins.
    Pure-Python fallback caps N at 4096 without NumPy.
    """
    seq = [int(x) % M for x in indices]
    n = len(seq)
    if n == 0:
        return {
            "dc_power": 0.0,
            "non_dc_powers": [],
            "max_non_dc_power": 0.0,
            "dominant_freq": 0,
            "total_power": 0.0,
            "null_baseline": 0.0,
            "capped": False,
        }

    null_baseline = float(n) * (1.0 - 1.0 / float(M))
    if np is not None:
        ind = np.zeros((M, n), dtype=np.float64)
        ind[np.asarray(seq, dtype=np.int64), np.arange(n)] = 1.0
        fft_vals = np.fft.fft(ind, axis=1)
        powers = (fft_vals.real ** 2 + fft_vals.imag ** 2).sum(axis=0).tolist()
    else:
        if n > 4096:
            raise ValueError(f"Pure-Python multichannel_dft_periodogram caps length at 4096 without NumPy (got {n})")
        powers = []
        two_pi_over_n = 2.0 * math.pi / float(n)
        for f in range(n):
            omega = two_pi_over_n * f
            re_parts = [0.0] * M
            im_parts = [0.0] * M
            # Accumulate per-channel via lists for math.fsum accuracy
            re_ch: List[List[float]] = [[] for _ in range(M)]
            im_ch: List[List[float]] = [[] for _ in range(M)]
            for t, sym in enumerate(seq):
                ang = omega * t
                re_ch[sym].append(math.cos(ang))
                im_ch[sym].append(-math.sin(ang))
            ch_pow: List[float] = []
            for a in range(M):
                if re_ch[a]:
                    ra = math.fsum(re_ch[a])
                    ia = math.fsum(im_ch[a])
                    ch_pow.append(ra * ra + ia * ia)
            powers.append(math.fsum(ch_pow))

    dc_power = float(powers[0])
    non_dc = [float(p) for p in powers[1:]]
    total_power = math.fsum(powers)
    if non_dc:
        max_idx = max(range(len(non_dc)), key=lambda idx: non_dc[idx])
        max_non_dc = non_dc[max_idx]
        dom_freq = max_idx + 1
    else:
        max_non_dc = 0.0
        dom_freq = 0

    return {
        "dc_power": dc_power,
        "non_dc_powers": non_dc,
        "max_non_dc_power": max_non_dc,
        "dominant_freq": dom_freq,
        "total_power": total_power,
        "null_baseline": null_baseline,
        "capped": False,
    }


def lag_mutual_information(indices: Sequence[int], max_lag: int = 32) -> List[Dict[str, float]]:
    """
    Compute lag-k mutual information I(X_t; X_{t+k}) in bits with Miller-Madow bias correction:
    MM = (K - 1)^2 / (2 * N_pairs * ln 2), clamped at 0.0.
    """
    seq = [int(x) % M for x in indices]
    n = len(seq)
    if n < 2 or max_lag < 1:
        return []

    eff_max = min(int(max_lag), n - 1)
    ln2 = math.log(2.0)
    rows: List[Dict[str, float]] = []
    for lag in range(1, eff_max + 1):
        n_pairs = n - lag
        cx = Counter(seq[:n_pairs])
        cy = Counter(seq[lag:])
        cxy = Counter((seq[i], seq[i + lag]) for i in range(n_pairs))
        terms = [
            (cnt / n_pairs) * math.log2((cnt * n_pairs) / (cx[x] * cy[y]))
            for (x, y), cnt in cxy.items()
            if cnt > 0
        ]
        mi_bits = max(0.0, math.fsum(terms))
        mm_bias = ((M - 1) ** 2) / (2.0 * n_pairs * ln2)
        mi_corr = max(0.0, mi_bits - mm_bias)
        rows.append({
            "lag": float(lag),
            "mi_bits": mi_bits,
            "mi_corrected_bits": mi_corr,
            "pairs": float(n_pairs),
        })
    return rows


def recurrence_radon_projection(indices: Sequence[int], continuous: bool = False) -> Dict[str, Any]:
    """
    Compute diagonal (j - i = d, d=1..N-1) and anti-diagonal (i + j = s, 0 <= i < j < N)
    Radon projections of the 2D recurrence matrix over Z29.
    """
    seq = [int(x) % M for x in indices]
    n = len(seq)
    if n < 2:
        return {
            "diagonal": [],
            "anti_diagonal": [],
            "max_diagonal_lag": 0,
            "max_anti_diagonal_lag": 0,
        }

    def _entry(a: int, b: int) -> float:
        if not continuous:
            return 1.0 if a == b else 0.0
        diff = abs(a - b)
        return float(min(diff, M - diff)) / 14.0

    diag_proj: List[float] = []
    for d in range(1, n):
        vals = [_entry(seq[i], seq[i + d]) for i in range(n - d)]
        diag_proj.append(math.fsum(vals) / float(len(vals)))

    anti_proj: List[float] = []
    for s in range(1, 2 * n - 2):
        i_min = max(0, s - n + 1)
        i_max = min(n - 1, (s - 1) // 2)
        vals = [_entry(seq[i], seq[s - i]) for i in range(i_min, i_max + 1)]
        if vals:
            anti_proj.append(math.fsum(vals) / float(len(vals)))
        else:
            anti_proj.append(0.0)

    max_diag = 1 + max(range(len(diag_proj)), key=lambda idx: diag_proj[idx]) if diag_proj else 0
    max_anti = 1 + max(range(len(anti_proj)), key=lambda idx: anti_proj[idx]) if anti_proj else 0
    return {
        "diagonal": diag_proj,
        "anti_diagonal": anti_proj,
        "max_diagonal_lag": max_diag,
        "max_anti_diagonal_lag": max_anti,
    }


__all__ = [
    "period_p_repeating_bigram_scan",
    "lag_repulsion_and_bigram_ic_scan",
    "sweep_2d_routes_z29",
    "multichannel_dft_periodogram",
    "lag_mutual_information",
    "recurrence_radon_projection",
]
