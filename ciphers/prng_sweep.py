"""
Historical 2012-2014 PRNG Hypothesis Bank & Section-Pooled Linear Annihilator (A7).

Implements:
1. Exact offline generators for Python MT19937, glibc TYPE_0 LCG, glibc TYPE_3
   31-word additive feedback random(), Java 48-bit java.util.Random, and RC4
   piped through canonical byte->Z29 mappings in ciphers/keymap.py.
2. Bounded Cicada 3301 seed bank (lexicon words, philosophical phrases, Gematria
   primes, and 2012-2014 release timestamps; exhaustive per-second timestamps
   gated behind explicit budget > 0).
3. Section-pooled 3-term GF(29) linear recurrence annihilator with hard N >= 3600
   identifiability guardrail.

Pure ciphers/ module (zero imports from agents/ or workstation/, numpy optional).
"""

from __future__ import annotations

import datetime
import functools
import math
import random
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

M = 29


def gen_mt19937_py(
    seed: Union[int, str, bytes],
    length: int,
    api: str = "randint_0_28",
) -> List[int]:
    """Generate Z_29 stream using isolated Python random.Random(seed)."""
    if length <= 0:
        return []
    rng = random.Random(seed)
    if api == "randint_0_28":
        return [rng.randint(0, 28) for _ in range(length)]
    if api == "randrange_29":
        return [rng.randrange(29) for _ in range(length)]
    if api == "getrandbits5_reject":
        out: List[int] = []
        while len(out) < length:
            v = rng.getrandbits(5)
            if v < M:
                out.append(v)
        return out
    if api == "int_random_29":
        return [int(rng.random() * M) % M for _ in range(length)]
    raise ValueError(f"Unsupported MT19937 API: {api!r}")


def gen_glibc_lcg(
    seed: int,
    length: int,
    mapping: str = "mod29",
) -> List[int]:
    """POSIX / glibc TYPE_0 LCG: s = (1103515245 * s + 12345) & 0x7FFFFFFF."""
    if length <= 0:
        return []
    s = int(seed) & 0x7FFFFFFF
    reject_limit = (0x80000000 // M) * M
    out: List[int] = []
    while len(out) < length:
        s = (1103515245 * s + 12345) & 0x7FFFFFFF
        if mapping == "reject":
            if s < reject_limit:
                out.append(s % M)
        elif mapping == "msb_mod29":
            out.append((s >> 16) % M)
        else:
            out.append(s % M)
    return out


def gen_glibc_random_type3(
    seed: int,
    length: int,
    mapping: str = "mod29",
) -> List[int]:
    """
    Exact GNU libc srandom(seed) / random() TYPE_3 31-word additive feedback generator:
    Park-Miller initialization followed by 310 warm-up steps and r[i] = r[i-3] + r[i-31].
    """
    if length <= 0:
        return []
    s_init = int(seed) & 0xFFFFFFFF
    if s_init == 0:
        s_init = 1
    r = [0] * 34
    r[0] = s_init
    for i in range(1, 31):
        # Signed 31-bit Park-Miller modulo 2147483647
        val = (16807 * r[i - 1]) % 2147483647
        r[i] = val
    for i in range(31, 34):
        r[i] = r[i - 31]

    buf = list(r)
    fptr = 3
    rptr = 0

    def _next_word() -> int:
        nonlocal fptr, rptr
        buf[fptr] = (buf[fptr] + buf[rptr]) & 0xFFFFFFFF
        res = (buf[fptr] >> 1) & 0x7FFFFFFF
        fptr = (fptr + 1) % 31
        rptr = (rptr + 1) % 31
        return res

    # Shift initial ring to 31-element circular buffer matching glibc post-init state
    # Run exact 344 - 34 = 310 warm-up cycles using linear history
    hist = list(r)
    for k in range(34, 344):
        hist.append((hist[k - 3] + hist[k - 31]) & 0xFFFFFFFF)

    reject_limit = (0x80000000 // M) * M
    out: List[int] = []
    idx = 344
    while len(out) < length:
        w = (hist[idx - 3] + hist[idx - 31]) & 0xFFFFFFFF
        hist.append(w)
        idx += 1
        val = (w >> 1) & 0x7FFFFFFF
        if mapping == "reject":
            if val < reject_limit:
                out.append(val % M)
        else:
            out.append(val % M)
    return out


def gen_java_random(
    seed: int,
    length: int,
    api: str = "next_int_29",
) -> List[int]:
    """Exact java.util.Random 48-bit LCG: (state * 0x5DEECE66D + 0xB) & ((1<<48)-1)."""
    if length <= 0:
        return []
    mask = (1 << 48) - 1
    state = (int(seed) ^ 0x5DEECE66D) & mask

    def _next(bits: int) -> int:
        nonlocal state
        state = (state * 0x5DEECE66D + 0xB) & mask
        return state >> (48 - bits)

    out: List[int] = []
    if api == "next_int_29":
        for _ in range(length):
            while True:
                bits = _next(31)
                val = bits % M
                if bits - val + (M - 1) >= 0:
                    # Wait: 2^31 - 1 = 2147483647; exact Java check uses signed 32-bit overflow
                    # In Python unsigned 31-bit: reject when bits >= (2^31 // 29) * 29 = 2147483635
                    if bits < 2147483635:
                        out.append(val)
                        break
    elif api == "next_int_mod29":
        for _ in range(length):
            out.append(_next(31) % M)
    else:
        raise ValueError(f"Unsupported Java Random API: {api!r}")
    return out


def gen_rc4_bytes(
    key: Union[bytes, str],
    length: int,
    drop_n: int = 0,
) -> bytes:
    """Standard RC4 KSA + PRGA with optional drop_n initial keystream bytes."""
    if length <= 0:
        return b""
    key_bytes = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    if not key_bytes:
        raise ValueError("RC4 key must be non-empty")

    s = list(range(256))
    j = 0
    k_len = len(key_bytes)
    for i in range(256):
        j = (j + s[i] + key_bytes[i % k_len]) & 0xFF
        s[i], s[j] = s[j], s[i]

    i = 0
    j = 0
    for _ in range(max(0, int(drop_n))):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]

    out = bytearray(length)
    for idx in range(length):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def build_cicada_seed_bank(
    *,
    include_lexicon: bool = True,
    include_timestamps: bool = True,
    budget: int = 0,
) -> Dict[str, List[Any]]:
    """
    Build bounded Cicada 3301 historical seed bank.
    Default (budget == 0): sacred lexicon words, philosophical phrases, Gematria primes,
    and key 2012-2014 daily/hourly timestamps.
    When budget > 0: expands per-second Unix timestamps around 2014-01-04 up to budget.
    """
    from ciphers.lexicon import generate_philosophical_phrases, get_master_dictionary

    text_seeds: List[str] = []
    int_seeds: List[int] = [0, 1, 42, 167, 317, 761, 1033, 3301, 13555, 13678, 14142]

    if include_lexicon:
        text_seeds.extend(get_master_dictionary()[:120])
        text_seeds.extend(generate_philosophical_phrases()[:30])

    if include_timestamps:
        # 2012-01-04, 2013-01-04, 2014-01-04 (LP release window) hourly anchors
        anchors = (
            datetime.datetime(2012, 1, 4, 0, 0, tzinfo=datetime.timezone.utc),
            datetime.datetime(2013, 1, 4, 0, 0, tzinfo=datetime.timezone.utc),
            datetime.datetime(2014, 1, 4, 0, 0, tzinfo=datetime.timezone.utc),
        )
        for dt in anchors:
            base_ts = int(dt.timestamp())
            for hr in range(-12, 36, 6):
                int_seeds.append(base_ts + hr * 3600)

        if budget > 0:
            lp_ts = int(datetime.datetime(2014, 1, 4, 0, 0, tzinfo=datetime.timezone.utc).timestamp())
            half = min(int(budget), 100000) // 2
            for delta in range(-half, half + 1):
                int_seeds.append(lp_ts + delta)

    # Deduplicate preserving order
    seen_s: set[str] = set()
    uniq_text: List[str] = []
    for s in text_seeds:
        if s not in seen_s:
            seen_s.add(s)
            uniq_text.append(s)

    seen_i: set[int] = set()
    uniq_int: List[int] = []
    for iv in int_seeds:
        if iv not in seen_i:
            seen_i.add(iv)
            uniq_int.append(iv)

    return {"text_seeds": uniq_text, "int_seeds": uniq_int}


def _fast_uni_bi_score(seq: Sequence[int], u_tbl: Sequence[float], b_tbl: Sequence[Sequence[float]]) -> float:
    n = len(seq)
    if n == 0:
        return -999.0
    u_sc = sum(u_tbl[x] for x in seq) / n
    if n < 2:
        return u_sc
    b_sc = sum(b_tbl[a][b] for a, b in zip(seq, seq[1:])) / (n - 1)
    return 0.35 * u_sc + 0.65 * b_sc


def sweep_prng_hypotheses(
    indices: Sequence[int],
    *,
    generators: Sequence[str] = ("mt19937_py", "glibc_type3", "java_random", "rc4"),
    seeds: Optional[Sequence[Any]] = None,
    include_lexicon: bool = True,
    include_timestamps: bool = True,
    budget: int = 0,
    modes: Sequence[str] = ("sub", "add", "beaufort"),
    f_skip: bool = False,
    anti_repeat: bool = False,
    top_k: int = 10,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """
    Sweep historically plausible 2012-2014 PRNG keystreams across declared APIs
    and byte->Z29 mappings (ciphers/keymap.py), returning exact coverage metadata.
    """
    from ciphers.agrippa import decode_runes
    from ciphers.keymap import MAPPINGS
    from ciphers.taxonomy import (
        RUNIC_BIGRAM_LOGP,
        RUNIC_UNIGRAM_LOGP,
        indices_to_runes,
        score_composite_runes,
    )
    from ciphers.unicity import classify_unicity

    c_seq = [int(x) % M for x in indices]
    n = len(c_seq)
    if n < 6:
        return {"candidates": [], "coverage": {}, "unicity": {}}

    if seeds is not None:
        text_seeds = [s for s in seeds if isinstance(s, (str, bytes))]
        int_seeds = [s for s in seeds if isinstance(s, int) and not isinstance(s, bool)]
    else:
        bank = build_cicada_seed_bank(
            include_lexicon=include_lexicon,
            include_timestamps=include_timestamps,
            budget=budget,
        )
        text_seeds = bank["text_seeds"]
        int_seeds = bank["int_seeds"]

    u_tbl = RUNIC_UNIGRAM_LOGP
    b_tbl = RUNIC_BIGRAM_LOGP
    prefix_n = min(n, 48)
    extra = max(16, n // 4) if (f_skip or anti_repeat) else 0

    screened: List[Tuple[float, str, str, str, Any, str, List[int]]] = []
    apis_tested: set[str] = set()
    mappings_tested: set[str] = set()
    n_tested = 0

    def _eval_stream(gen_name: str, api_name: str, map_name: str, seed_val: Any, ks: List[int]) -> None:
        nonlocal n_tested
        apis_tested.add(api_name)
        mappings_tested.add(map_name)
        for mode in modes:
            n_tested += 1
            if mode == "add":
                dec = [(c_seq[i] + ks[i]) % M for i in range(prefix_n)]
            elif mode == "beaufort":
                dec = [(ks[i] - c_seq[i]) % M for i in range(prefix_n)]
            else:
                dec = [(c_seq[i] - ks[i]) % M for i in range(prefix_n)]
            sc = _fast_uni_bi_score(dec, u_tbl, b_tbl)
            screened.append((sc, gen_name, api_name, map_name, seed_val, mode, ks))

    for gen_name in generators:
        if cancel_event is not None and cancel_event.is_set():
            break
        if gen_name == "mt19937_py":
            for sv in int_seeds + text_seeds[:40]:
                for api in ("randint_0_28", "getrandbits5_reject"):
                    ks = gen_mt19937_py(sv, n + extra, api=api)
                    _eval_stream(gen_name, api, "direct", sv, ks)
        elif gen_name == "glibc_lcg":
            for sv in int_seeds:
                for mname in ("mod29", "reject"):
                    ks = gen_glibc_lcg(sv, n + extra, mapping=mname)
                    _eval_stream(gen_name, "type0_lcg", mname, sv, ks)
        elif gen_name == "glibc_type3":
            for sv in int_seeds:
                for mname in ("mod29", "reject"):
                    ks = gen_glibc_random_type3(sv, n + extra, mapping=mname)
                    _eval_stream(gen_name, "type3_random", mname, sv, ks)
        elif gen_name == "java_random":
            for sv in int_seeds:
                for api in ("next_int_29", "next_int_mod29"):
                    ks = gen_java_random(sv, n + extra, api=api)
                    _eval_stream(gen_name, api, "direct", sv, ks)
        elif gen_name == "rc4":
            rc4_seeds = text_seeds if text_seeds else ["DIVINITY"]
            for sv in rc4_seeds:
                for drop_n in (0, 768):
                    raw_bytes = gen_rc4_bytes(sv, (n + extra) * 2, drop_n=drop_n)
                    for mname, mapper in MAPPINGS.items():
                        ks = mapper(raw_bytes)
                        if len(ks) >= n + extra:
                            _eval_stream(gen_name, f"rc4_drop{drop_n}", mname, sv, ks[: n + extra])

    screened.sort(key=lambda item: -item[0])
    candidates: List[Dict[str, Any]] = []

    for _, gen_name, api_name, map_name, seed_val, mode, ks in screened[: max(top_k * 2, 10)]:
        if anti_repeat:
            from ciphers.skip_beam import decode_skip_aware_beam

            beam_res = decode_skip_aware_beam(c_seq, ks, beam_width=64, max_skip=3, mode=mode, periodic=False)
            dec = beam_res["dec_indices"]
        elif f_skip:
            from ciphers.solvers_ext import solve_stream_selective_fskip

            f_hits = solve_stream_selective_fskip(c_seq, ks, max_offset=0, mode=mode)
            dec = f_hits[0]["dec_indices"] if f_hits else [(c_seq[i] - ks[i]) % M for i in range(n)]
        else:
            if mode == "add":
                dec = [(c_seq[i] + ks[i]) % M for i in range(n)]
            elif mode == "beaufort":
                dec = [(ks[i] - c_seq[i]) % M for i in range(n)]
            else:
                dec = [(c_seq[i] - ks[i]) % M for i in range(n)]

        comp_sc = float(score_composite_runes(dec))
        runes_str = indices_to_runes(dec)
        candidates.append({
            "method": f"PRNG_{gen_name.upper()}",
            "generator": gen_name,
            "api": api_name,
            "mapping": map_name,
            "seed": repr(seed_val),
            "mode": mode,
            "score": round(comp_sc, 4),
            "dec_indices": dec,
            "plaintext_runes": runes_str,
            "plaintext_latin": decode_runes(runes_str),
        })

    candidates.sort(key=lambda c: -c["score"])
    top_cands = candidates[:top_k]
    coverage = {
        "generators_tested": list(generators),
        "apis_tested": sorted(apis_tested),
        "mappings_tested": sorted(mappings_tested),
        "seed_count": len(int_seeds) + len(text_seeds),
        "n_eff": max(1, n_tested),
        "budget": budget,
    }
    uni = classify_unicity(
        "prng_sweep",
        n,
        seed_count=max(1, coverage["seed_count"]),
        api_count=max(1, len(apis_tested)),
        mapping_count=max(1, len(mappings_tested)),
    )
    return {
        "candidates": top_cands,
        "best_candidate": top_cands[0] if top_cands else None,
        "coverage": coverage,
        "unicity": uni,
    }


@functools.lru_cache(maxsize=8)
def _build_3term_convolution_llr(a1: int, a2: int) -> Tuple[Tuple[float, ...], float]:
    """
    Precompute exact 3-term Futhorc unigram convolution P(p_n - a1*p_{n-lag1} - a2*p_{n-lag2} mod 29)
    and return (llr_table, std_under_h0).
    """
    from ciphers.taxonomy import RUNIC_UNIGRAM_LOGP

    p = [math.exp(x) for x in RUNIC_UNIGRAM_LOGP]
    s = sum(p)
    p = [x / s for x in p]

    # Step 1: d1 = (p_n - a1 * p_{n-lag1}) mod 29
    conv1 = [0.0] * M
    for i in range(M):
        for j in range(M):
            conv1[(i - a1 * j) % M] += p[i] * p[j]

    # Step 2: d2 = (d1 - a2 * p_{n-lag2}) mod 29
    conv2 = [0.0] * M
    for i in range(M):
        for k in range(M):
            conv2[(i - a2 * k) % M] += conv1[i] * p[k]

    u_null = 1.0 / M
    llr = [math.log(max(1e-12, q) / u_null) for q in conv2]
    mean_h0 = sum(llr) / M
    var_h0 = sum((x - mean_h0) ** 2 for x in llr) / M
    return tuple(llr), math.sqrt(max(1e-12, var_h0))


def annihilation_scan(
    indices: Sequence[int],
    *,
    lag_pairs: Optional[Sequence[Tuple[int, int]]] = None,
    coeff_pairs: Sequence[Tuple[int, int]] = ((1, 1), (1, 28), (28, 1)),
    min_identifiable_len: int = 3600,
    seed: int = 3301,
) -> Dict[str, Any]:
    """
    Section-pooled 3-term GF(29) linear recurrence annihilation detector.
    Enforces a strict N >= 3600 identifiability floor: below 3,600 runes, KL ~ 0.00281 nats/rune
    cannot achieve 90% detection power, so status is forced to 'inconclusive_insufficient_length'.
    """
    from ciphers.taxonomy import _sidak_or_bonferroni_padj, compute_z_crit

    _ = seed
    seq = [int(x) % M for x in indices]
    n = len(seq)
    if lag_pairs is None:
        cands_lags = [(a, b) for a in range(2, 10) for b in range(1, a)]
    else:
        cands_lags = [(int(a), int(b)) for a, b in lag_pairs if a >= 1 and b >= 1]

    identifiable = n >= min_identifiable_len
    n_tests = max(1, len(cands_lags) * len(coeff_pairs))
    z_crit = float(compute_z_crit(n_tests))

    hits: List[Dict[str, Any]] = []
    for a1, a2 in coeff_pairs:
        llr, sd_h0 = _build_3term_convolution_llr(a1 % M, a2 % M)
        mean_h0 = sum(llr) / M
        for l1, l2 in cands_lags:
            start = max(l1, l2)
            m_obs = n - start
            if m_obs < 10:
                continue
            tot = 0.0
            for t in range(start, n):
                y = (seq[t] - a1 * seq[t - l1] - a2 * seq[t - l2]) % M
                tot += llr[y]
            z_sc = (tot - m_obs * mean_h0) / max(1e-9, math.sqrt(m_obs) * sd_h0)
            p_raw = 0.5 * math.erfc(z_sc / math.sqrt(2.0))
            p_adj = float(_sidak_or_bonferroni_padj(p_raw, n_tests))
            hits.append({
                "lags": [l1, l2],
                "coeffs": [a1, a2],
                "n_obs": m_obs,
                "llr_sum": round(tot, 4),
                "z_score": round(z_sc, 4),
                "p_adj": round(p_adj, 6),
            })

    hits.sort(key=lambda h: -h["z_score"])
    best = hits[0] if hits else None

    if not identifiable:
        status = "inconclusive_insufficient_length"
        is_sig = False
    elif best and best["z_score"] >= z_crit and best["p_adj"] < 0.05:
        status = "signal"
        is_sig = True
    else:
        status = "excluded"
        is_sig = False

    return {
        "length": n,
        "identifiable": identifiable,
        "min_recommended_length": min_identifiable_len,
        "status": status,
        "is_significant": is_sig,
        "z_crit": round(z_crit, 4),
        "n_tests": n_tests,
        "best_operator": best,
        "top_operators": hits[:10],
    }


__all__ = [
    "gen_mt19937_py",
    "gen_glibc_lcg",
    "gen_glibc_random_type3",
    "gen_java_random",
    "gen_rc4_bytes",
    "build_cicada_seed_bank",
    "sweep_prng_hypotheses",
    "annihilation_scan",
]
