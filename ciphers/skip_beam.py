"""
Skip-Aware Beam / Viterbi Decoder, Unified FST Key Scheduler, and Plant-and-Recover Harness.
Pure ciphers/ module (zero imports from agents/ or workstation/).

Addresses LP2's empirical anti-repeat doublet suppression (~82% rejection on c_i == c_{i-1})
where rigid-alignment decoders desynchronize immediately on the first skipped key position.
"""

from __future__ import annotations

from dataclasses import dataclass
import functools
import inspect
import random
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

try:
    from ciphers.rust_accel import is_rust_available, rust_decode_skip_beam
except ImportError:
    try:
        from rust_accel import is_rust_available, rust_decode_skip_beam  # type: ignore[no-redef]
    except ImportError:
        is_rust_available = lambda: False  # type: ignore[assignment]
        rust_decode_skip_beam = None  # type: ignore[assignment]

M = 29


@dataclass(frozen=True)
class FstRule:
    """Finite-state key-scheduler rule over GF(29)."""
    trigger: str  # "fehu_pt" | "fehu_ct" | "collision_ct" | "word_end"
    action: str   # "pause" | "reset" | "advance" | "offset" | "affine" | "skip_reject"
    pass_through: bool = False
    offset_step: int = 0
    affine_a: int = 1
    affine_b: int = 0


@functools.lru_cache(maxsize=1)
def _get_lm_tables() -> Tuple[Tuple[float, ...], Tuple[Tuple[float, ...], ...], Any]:
    """Lazily fetch calibrated Z29 language tables from ciphers.taxonomy."""
    from ciphers.taxonomy import RUNIC_BIGRAM_LOGP, RUNIC_TRIGRAM_LOGP, RUNIC_UNIGRAM_LOGP

    u = tuple(float(x) for x in RUNIC_UNIGRAM_LOGP)
    b = tuple(tuple(float(x) for x in row) for row in RUNIC_BIGRAM_LOGP)
    return u, b, RUNIC_TRIGRAM_LOGP


def _enc_scalar(p: int, k: int, mode: str) -> int:
    if mode == "sub":
        return (p + k) % M
    if mode == "add":
        return (p - k) % M
    if mode == "beaufort":
        return (k - p) % M
    raise ValueError(f"Unsupported mode: {mode!r}")


def _dec_scalar(c: int, k: int, mode: str) -> int:
    if mode == "sub":
        return (c - k) % M
    if mode == "add":
        return (c + k) % M
    if mode == "beaufort":
        return (k - c) % M
    raise ValueError(f"Unsupported mode: {mode!r}")


def simulate_anti_repeat_cipher(
    plain_indices: Sequence[int],
    keystream: Sequence[int],
    p_keep: float = 0.18,
    mode: str = "sub",
    periodic: bool = True,
    max_reject_per_pos: int = 16,
    seed: int = 3301,
) -> Tuple[List[int], List[int]]:
    """
    Encrypt plain_indices under keystream with stochastic anti-repeat rejection sampling:
    whenever c == prev_c, reject with probability (1 - p_keep), advancing the keystream pointer
    and re-encrypting the same plaintext symbol.
    Returns (cipher_indices, key_positions_used).
    """
    if not plain_indices:
        return [], []
    if not keystream:
        raise ValueError("keystream must be non-empty")

    rng = random.Random(seed)
    k_len = len(keystream)
    k_ptr = 0
    cipher: List[int] = []
    used_ptrs: List[int] = []
    prev_c: Optional[int] = None

    for p_raw in plain_indices:
        p_val = int(p_raw) % M
        rejects = 0
        while True:
            idx = k_ptr % k_len if periodic else k_ptr
            if idx >= k_len:
                raise ValueError("Keystream exhausted during anti-repeat simulation")
            k_val = int(keystream[idx]) % M
            c_val = _enc_scalar(p_val, k_val, mode)
            if prev_c is not None and c_val == prev_c and rejects < max_reject_per_pos:
                if rng.random() >= p_keep:
                    k_ptr += 1
                    rejects += 1
                    continue
            cipher.append(c_val)
            used_ptrs.append(k_ptr)
            prev_c = c_val
            k_ptr += 1
            break

    return cipher, used_ptrs


def _lm_step_score(
    ctx: Tuple[int, ...],
    p_val: int,
    lm_order: int,
    u_tbl: Tuple[float, ...],
    b_tbl: Tuple[Tuple[float, ...], ...],
    t_tbl: Any,
) -> float:
    u_s = u_tbl[p_val]
    if lm_order <= 1 or not ctx:
        return u_s
    b_s = b_tbl[ctx[-1]][p_val]
    if lm_order == 2 or len(ctx) < 2 or t_tbl is None:
        return 0.35 * u_s + 0.65 * b_s
    t_s = float(t_tbl[ctx[-2]][ctx[-1]][p_val])
    return 0.25 * u_s + 0.45 * b_s + 0.30 * t_s


def decode_skip_aware_beam(
    cipher: Sequence[int],
    keystream: Sequence[int],
    beam_width: int = 128,
    max_skip: int = 4,
    skip_penalty: float = -1.7,
    lm_order: int = 3,
    mode: str = "sub",
    skip_model: str = "strict_rejection",
    periodic: bool = True,
    cancel_event: Optional[threading.Event] = None,
    progress_callback: Optional[Callable[[Any], None]] = None,
) -> Dict[str, Any]:
    """
    Beam/Viterbi decoder with state recombination over (key_ptr, lm_context) supporting:
    - skip_model='strict_rejection': enforces exact Model A constraint
      D(c_i, k_{ptr+s}) == D(c_{i-1}, k_{ptr+r}) mod 29 for all 0 <= r < s.
    - skip_model='unconstrained': Model B arbitrary sync recovery with skip_penalty * s.
    """
    n = len(cipher)
    k_len = len(keystream)
    if n == 0 or k_len == 0 or beam_width <= 0:
        return {
            "dec_indices": [],
            "skip_trace": [],
            "total_skips": 0,
            "score": -999.0,
            "mode": mode,
            "skip_model": skip_model,
            "cancelled": False,
        }
    if skip_model not in ("strict_rejection", "unconstrained"):
        raise ValueError(f"Unsupported skip_model: {skip_model!r}")
    if mode not in ("sub", "add", "beaufort"):
        raise ValueError(f"Unsupported mode: {mode!r}")

    u_tbl, b_tbl, t_tbl = _get_lm_tables()
    c_list = [int(x) % M for x in cipher]
    k_list = [int(x) % M for x in keystream]

    if progress_callback is None and rust_decode_skip_beam is not None and is_rust_available():
        rust_res = rust_decode_skip_beam(
            cipher=c_list,
            keystream=k_list,
            beam_width=beam_width,
            max_skip=max_skip,
            skip_penalty=skip_penalty,
            lm_order=lm_order,
            mode=mode,
            skip_model=skip_model,
            periodic=periodic,
            u_tbl=u_tbl,
            b_tbl=b_tbl,
            t_tbl=t_tbl,
            cancel_event=cancel_event,
        )
        if rust_res is not None:
            dec, skips, total_skips, norm_sc, cancelled = rust_res
            return {
                "dec_indices": dec,
                "skip_trace": skips,
                "total_skips": total_skips,
                "score": round(norm_sc, 4),
                "mode": mode,
                "skip_model": skip_model,
                "cancelled": cancelled,
            }

    ctx_len = max(0, min(2, lm_order - 1))

    def _k_at(ptr: int) -> Optional[int]:
        if periodic:
            return k_list[ptr % k_len]
        return k_list[ptr] if ptr < k_len else None

    # First symbol uses pointer 0 (no prior symbol can trigger anti-repeat rejection).
    k0 = _k_at(0)
    if k0 is None:
        return {
            "dec_indices": list(c_list),
            "skip_trace": [],
            "total_skips": 0,
            "score": -999.0,
            "mode": mode,
            "skip_model": skip_model,
            "cancelled": False,
        }

    p0 = _dec_scalar(c_list[0], k0, mode)
    sc0 = _lm_step_score((), p0, lm_order, u_tbl, b_tbl, t_tbl)
    init_ctx = (p0,) if ctx_len >= 1 else ()
    # state key: (canonical_k_ptr, ctx) -> (score, real_k_ptr, p_val, node_id)
    nodes: List[Tuple[int, int, int]] = [(p0, 0, -1)]  # (plain_sym, skip_used, parent_node_id)
    beam: Dict[Tuple[int, Tuple[int, ...]], Tuple[float, int, int]] = {
        (0 if not periodic else 0, init_ctx): (sc0, 0, 0)
    }

    last_emit = time.monotonic()
    cancelled = False

    for i in range(1, n):
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            break
        if progress_callback is not None:
            now = time.monotonic()
            if now - last_emit >= 0.10:
                last_emit = now
                try:
                    progress_callback({"phase": "skip_beam", "completed": i, "total": n})
                except Exception:
                    pass

        ci = c_list[i]
        c_prev = c_list[i - 1]
        next_beam: Dict[Tuple[int, Tuple[int, ...]], Tuple[float, int, int]] = {}

        for (_, ctx), (sc, prev_ptr, parent_id) in beam.items():
            base_ptr = prev_ptr + 1
            for s in range(0, max_skip + 1):
                cand_ptr = base_ptr + s
                k_cand = _k_at(cand_ptr)
                if k_cand is None:
                    break
                pi = _dec_scalar(ci, k_cand, mode)

                if s > 0 and skip_model == "strict_rejection":
                    valid_reject = True
                    for r in range(s):
                        k_rej = _k_at(base_ptr + r)
                        if k_rej is None or _dec_scalar(c_prev, k_rej, mode) != pi:
                            valid_reject = False
                            break
                    if not valid_reject:
                        continue

                step_sc = _lm_step_score(ctx, pi, lm_order, u_tbl, b_tbl, t_tbl)
                new_sc = sc + step_sc + (s * skip_penalty if s > 0 else 0.0)
                new_ctx = (ctx + (pi,))[-ctx_len:] if ctx_len > 0 else ()
                state_k = (cand_ptr % k_len) if periodic else cand_ptr
                key = (state_k, new_ctx)

                existing = next_beam.get(key)
                if existing is None or new_sc > existing[0]:
                    node_id = len(nodes)
                    nodes.append((pi, s, parent_id))
                    next_beam[key] = (new_sc, cand_ptr, node_id)

        if not next_beam:
            break
        if len(next_beam) > beam_width:
            top_items = sorted(next_beam.items(), key=lambda kv: -kv[1][0])[:beam_width]
            beam = dict(top_items)
        else:
            beam = next_beam

    if not beam:
        return {
            "dec_indices": list(c_list),
            "skip_trace": [],
            "total_skips": 0,
            "score": -999.0,
            "mode": mode,
            "skip_model": skip_model,
            "cancelled": cancelled,
        }

    best_key = max(beam, key=lambda k: beam[k][0])
    best_total_sc, _, best_node = beam[best_key]

    dec: List[int] = []
    skips: List[int] = []
    cur = best_node
    while cur != -1:
        p_sym, sk, parent = nodes[cur]
        dec.append(p_sym)
        skips.append(sk)
        cur = parent
    dec.reverse()
    skips.reverse()

    return {
        "dec_indices": dec,
        "skip_trace": skips,
        "total_skips": sum(skips),
        "score": round(best_total_sc / max(1, len(dec)), 4),
        "mode": mode,
        "skip_model": skip_model,
        "cancelled": cancelled,
    }


def _default_fst_rules() -> Tuple[FstRule, ...]:
    return (
        FstRule(trigger="fehu_pt", action="pause", pass_through=True),
        FstRule(trigger="fehu_ct", action="pause", pass_through=True),
        FstRule(trigger="fehu_ct", action="reset", pass_through=False),
        FstRule(trigger="fehu_pt", action="offset", pass_through=False, offset_step=1),
        FstRule(trigger="collision_ct", action="skip_reject", pass_through=False),
        FstRule(trigger="word_end", action="reset", pass_through=False),
        FstRule(trigger="word_end", action="affine", pass_through=False, affine_a=1, affine_b=1),
    )


def _advance_fst_state(
    k_ptr: int,
    cum_offset: int,
    a_pow: int,
    b_shift: int,
    rule: FstRule,
    triggered: bool,
) -> Tuple[int, int, int, int]:
    """Update key pointer and dynamic affine/offset state after one FST step."""
    if not triggered:
        return k_ptr + 1, cum_offset, a_pow, b_shift
    if rule.action == "reset":
        next_ptr = 0
    elif rule.action == "advance":
        next_ptr = k_ptr + 2
    elif rule.action != "pause":
        next_ptr = k_ptr + 1
    else:
        next_ptr = k_ptr

    if rule.action == "offset":
        cum_offset = (cum_offset + rule.offset_step) % M
    elif rule.action == "affine":
        aff_a = rule.affine_a % M
        aff_b = rule.affine_b % M
        b_shift = (aff_a * b_shift + aff_b) % M
        a_pow = (a_pow * aff_a) % M
    return next_ptr, cum_offset, a_pow, b_shift


def _apply_fehu_passthrough_beam(
    c_list: Sequence[int],
    k_list: Sequence[int],
    rule: FstRule,
    mode: str,
    beam_width: int = 24,
) -> List[int]:
    """
    Resolve the intrinsic pass-through Fehu ambiguity (c == 0 may be literal F or Enc(p, k) == 0)
    via a small LM-guided beam over state (k_ptr % k_len, cum_offset, a_pow, b_shift, ctx).
    """
    u_tbl, b_tbl, t_tbl = _get_lm_tables()
    k_len = len(k_list)
    # State -> (score, k_ptr, cum_offset, a_pow, b_shift, ctx, path)
    beam: Dict[Tuple[int, int, int, int, Tuple[int, ...]], Tuple[float, int, int, int, int, Tuple[int, ...], List[int]]] = {
        (0, 0, 1, 0, ()): (0.0, 0, 0, 1, 0, (), [])
    }

    for c_val in c_list:
        next_beam: Dict[Tuple[int, int, int, int, Tuple[int, ...]], Tuple[float, int, int, int, int, Tuple[int, ...], List[int]]] = {}
        for _, (sc, k_ptr, cum_off, a_pow, b_sh, ctx, path) in beam.items():
            k_base = (a_pow * k_list[k_ptr % k_len] + b_sh + cum_off) % M
            p_norm = _dec_scalar(c_val, k_base, mode)

            branches: List[Tuple[int, bool]] = []
            if c_val == 0:
                branches.append((0, True))
                if p_norm != 0:
                    branches.append((p_norm, False))
            else:
                branches.append((p_norm, False))

            for p_out, trig in branches:
                nk, noff, na, nb = _advance_fst_state(k_ptr, cum_off, a_pow, b_sh, rule, trig)
                step_sc = _lm_step_score(ctx, p_out, 3, u_tbl, b_tbl, t_tbl)
                new_sc = sc + step_sc
                new_ctx = (ctx + (p_out,))[-2:]
                skey = (nk % k_len, noff, na, nb, new_ctx)
                prev = next_beam.get(skey)
                if prev is None or new_sc > prev[0]:
                    next_beam[skey] = (new_sc, nk, noff, na, nb, new_ctx, path + [p_out])

        if len(next_beam) > beam_width:
            beam = dict(sorted(next_beam.items(), key=lambda kv: -kv[1][0])[:beam_width])
        else:
            beam = next_beam

    best = max(beam.values(), key=lambda item: item[0])
    return best[6]


def _apply_fst_rule(
    c_list: Sequence[int],
    k_list: Sequence[int],
    rule: FstRule,
    mode: str,
    word_end_set: set[int],
) -> List[int]:
    """Apply a single deterministic FST key-scheduler rule across ciphertext c_list."""
    if rule.trigger == "fehu_pt" and rule.pass_through:
        return _apply_fehu_passthrough_beam(c_list, k_list, rule, mode)

    k_len = len(k_list)
    k_ptr = 0
    cum_offset = 0
    a_pow = 1
    b_shift = 0
    out: List[int] = []
    prev_c: Optional[int] = None

    for i, c_val in enumerate(c_list):
        if rule.trigger == "collision_ct" and rule.action == "skip_reject" and prev_c is not None and c_val == prev_c:
            k_ptr += 1

        k_base = (a_pow * k_list[k_ptr % k_len] + b_shift + cum_offset) % M
        p_raw = _dec_scalar(c_val, k_base, mode)

        triggered = (
            (rule.trigger == "fehu_pt" and p_raw == 0)
            or (rule.trigger == "fehu_ct" and c_val == 0)
            or (rule.trigger == "collision_ct" and prev_c is not None and c_val == prev_c)
            or (rule.trigger == "word_end" and i in word_end_set)
        )

        p_val = c_val if (triggered and rule.pass_through) else p_raw
        out.append(p_val)
        k_ptr, cum_offset, a_pow, b_shift = _advance_fst_state(
            k_ptr, cum_offset, a_pow, b_shift, rule, triggered
        )
        prev_c = c_val
    return out


def unified_fst_sweep(
    cipher: Sequence[int],
    key: Sequence[int],
    rules: Optional[Sequence[FstRule]] = None,
    mode: str = "sub",
    word_end_positions: Optional[Sequence[int]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """Sweep deterministic FST rules over (cipher, key) and rank by composite runic fitness."""
    from ciphers.taxonomy import score_composite_runes

    if not cipher or not key:
        return {"candidates": [], "n_tested_hypotheses": 0, "cancelled": False}

    c_list = [int(x) % M for x in cipher]
    k_list = [int(x) % M for x in key]
    active_rules = list(rules) if rules is not None else list(_default_fst_rules())
    word_end_set = set(word_end_positions or ())

    candidates: List[Dict[str, Any]] = []
    tested = 0
    cancelled = False
    for rule in active_rules:
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            break
        tested += 1
        dec = _apply_fst_rule(c_list, k_list, rule, mode, word_end_set)
        sc = float(score_composite_runes(dec))
        candidates.append(
            {
                "rule": rule,
                "mode": mode,
                "dec_indices": dec,
                "score": round(sc, 4),
            }
        )

    candidates.sort(key=lambda item: -item["score"])
    return {
        "candidates": candidates,
        "n_tested_hypotheses": tested,
        "cancelled": cancelled,
    }


def _call_solver(
    solver_fn: Callable[..., Dict[str, Any]],
    cipher: List[int],
    keystream: List[int],
) -> Dict[str, Any]:
    sig = inspect.signature(solver_fn)
    params = [
        p
        for p in sig.parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    if len(params) >= 2:
        return solver_fn(cipher, keystream)
    return solver_fn(cipher)


def plant_and_recover_benchmark(
    solver_fn: Callable[..., Dict[str, Any]],
    plaintext_samples: Sequence[Sequence[int]],
    anti_repeat_p_keep: float = 0.18,
    trials: int = 20,
    seed: int = 3301,
    detector_id: str = "skip_beam",
    family: str = "anti_repeat_stream",
    mode: str = "sub",
    key_period: int = 13,
    min_accuracy: float = 0.85,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """
    Pure Plant-and-Recover positive control under synthetic anti-repeat rejection sampling.
    Returns a calibrated report dict (persist via agents.evidence.record_plant_and_recover_report).
    """
    samples = [list(s) for s in plaintext_samples if len(s) >= 8]
    if not samples or trials <= 0:
        return {
            "detector_id": detector_id,
            "family": family,
            "n_symbols": 0,
            "power": 0.0,
            "trials": 0,
            "recovered": 0,
            "mean_accuracy": 0.0,
            "anti_repeat_p_keep": anti_repeat_p_keep,
            "cancelled": False,
        }

    rng = random.Random(seed)
    successes = 0
    accuracies: List[float] = []
    completed_trials = 0
    cancelled = False
    total_len = 0

    for t in range(trials):
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            break
        pt = samples[t % len(samples)]
        total_len += len(pt)
        key = [rng.randrange(M) for _ in range(max(1, key_period))]
        ct, _ = simulate_anti_repeat_cipher(
            pt,
            key,
            p_keep=anti_repeat_p_keep,
            mode=mode,
            periodic=True,
            seed=seed + t * 31,
        )
        res = _call_solver(solver_fn, ct, key)
        dec = list(res.get("dec_indices") or [])
        matches = sum(1 for a, b in zip(pt, dec) if a == b)
        acc = matches / max(1, len(pt))
        accuracies.append(acc)
        if acc >= min_accuracy:
            successes += 1
        completed_trials += 1

    mean_n = round(total_len / completed_trials) if completed_trials else 0
    power = (successes / completed_trials) if completed_trials else 0.0
    mean_acc = (sum(accuracies) / len(accuracies)) if accuracies else 0.0

    return {
        "detector_id": detector_id,
        "family": family,
        "n_symbols": int(mean_n),
        "power": round(power, 4),
        "trials": completed_trials,
        "recovered": successes,
        "mean_accuracy": round(mean_acc, 4),
        "anti_repeat_p_keep": float(anti_repeat_p_keep),
        "notes": f"plant_and_recover mode={mode} period={key_period}",
        "cancelled": cancelled,
    }


__all__ = [
    "FstRule",
    "simulate_anti_repeat_cipher",
    "decode_skip_aware_beam",
    "unified_fst_sweep",
    "plant_and_recover_benchmark",
]
