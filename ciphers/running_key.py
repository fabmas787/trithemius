"""
Running-Key Cipher Engine — GF(29) Futhorc Running-Key & Book Cipher Engine.
Provides comprehensive running-key cryptanalysis for Liber Primus and Cicada 3301
canonical texts over GF(29) Futhorc with Fehu-skip support.

Features:
- Arbitrary Latin / Runic text to GF(29) Futhorc keystream conversion
- Multi-mode running key encryption and decryption (sub, add, beaufort)
- Dynamic Fehu-skip keystream propagation (pointer pauses when cleartext is 0 / Fehu)
- Sliding window keystream scanning with calibrated runic linguistic scoring
- Reference text and directory batch scanning
- Persistent ledger logging into SQLite canonical attempts
"""

import os
import sys
import heapq
import math
import time
import random
import hashlib
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    from ciphers.telemetry import (
        TelemetryEmitter,
        PhaseStatus,
    )
except ImportError:
    TelemetryEmitter = None
    PhaseStatus = None

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(CURRENT_DIR)
CORPUS_DIR = os.path.join(BASE_DIR, "corpus")
REFERENCE_DIR = os.path.join(CORPUS_DIR, "reference_texts")

if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

try:
    from ciphers.agrippa import (
        INDEX_BY_RUNE,
        latin_to_rune,
        decode_runes,
        index_to_rune,
    )
    from ciphers.kasiski import (
        GATEKEEPER_THRESHOLD,
        score_composite_runes,
    )
except ImportError:
    from agrippa import (
        INDEX_BY_RUNE,
        latin_to_rune,
        decode_runes,
        index_to_rune,
    )
    from kasiski import (
        GATEKEEPER_THRESHOLD,
        score_composite_runes,
    )

M = 29  # Field size GF(29)


class DecodedString(str):
    """
    Decoded string result that behaves as human-readable Latin plaintext by default,
    while also exposing the authentic Futhorc runes and matching comparisons to both.
    """
    def __new__(cls, latin: str, runes: str):
        obj = str.__new__(cls, latin)
        obj.latin = latin
        obj.runes = runes
        return obj

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, str):
            return str(self) == other or self.runes == other
        return super().__eq__(other)

    def __hash__(self) -> int:
        return hash(str(self))

    def __repr__(self) -> str:
        return f"DecodedString({super().__repr__()}, runes={self.runes!r})"


def text_to_rune_indices(text: str) -> List[int]:
    """
    Converts text (Latin or Futhorc runes) into rune indices in GF(29) [0..28].
    Uses latin_to_rune and INDEX_BY_RUNE from agrippa.py.
    """
    if not text:
        return []
    # If text contains Latin letters, convert via latin_to_rune (which also preserves existing runes)
    has_latin = any(c.isalpha() and c.isascii() for c in text)
    rune_str = latin_to_rune(text) if has_latin else text
    return [INDEX_BY_RUNE[c] for c in rune_str if c in INDEX_BY_RUNE]


def running_key_decrypt(
    cipher_indices: List[int],
    key_stream: List[int],
    mode: str = "sub",
    f_skip: bool = False,
    offset: int = 0,
) -> Tuple[List[int], str]:
    """
    Decrypts cipher rune indices using a running keystream over GF(29).

    Modes:
      - 'sub': Standard Vigenère subtraction: P_i = (C_i - K) mod 29
      - 'add': Additive inverse: P_i = (C_i + K) mod 29
      - 'beaufort': Beaufort cipher: P_i = (K - C_i) mod 29

    Fehu-skip:
      When f_skip=True, if plaintext rune index is 0 (Fehu), the key pointer
      does not advance for the subsequent rune.

    Returns:
      (plain_indices, plain_str)
    """
    if not cipher_indices:
        return [], DecodedString("", "")
    if not key_stream:
        raise ValueError("Keystream cannot be empty")

    mode_norm = mode.lower().strip()
    k_len = len(key_stream)
    plain_indices: List[int] = []
    k_ptr = offset

    for c_val in cipher_indices:
        k_val = key_stream[k_ptr % k_len]
        if mode_norm == "sub":
            p_val = (c_val - k_val) % M
        elif mode_norm in ("add", "variant_beaufort"):
            p_val = (c_val + k_val) % M
        elif mode_norm == "beaufort":
            p_val = (k_val - c_val) % M
        else:
            raise ValueError(f"Unsupported decryption mode '{mode}'. Use 'sub', 'add', or 'beaufort'.")

        plain_indices.append(p_val)

        if f_skip and p_val == 0:
            # Fehu-skip: pointer does NOT advance
            pass
        else:
            k_ptr += 1

    rune_str = "".join(index_to_rune(p) for p in plain_indices)
    latin_str = decode_runes(rune_str)
    return plain_indices, DecodedString(latin_str, rune_str)


def running_key_encrypt(
    plain_indices: List[int],
    key_stream: List[int],
    mode: str = "sub",
    f_skip: bool = False,
    offset: int = 0,
) -> List[int]:
    """
    Encrypts plain rune indices using a running keystream over GF(29).
    Exact mathematical inverse of running_key_decrypt.

    Modes:
      - 'sub': Inverse of P = (C - K) mod 29 -> C = (P + K) mod 29
      - 'add': Inverse of P = (C + K) mod 29 -> C = (P - K) mod 29
      - 'beaufort': Inverse of P = (K - C) mod 29 -> C = (K - P) mod 29

    Fehu-skip:
      When f_skip=True, if plaintext rune index is 0 (Fehu), the key pointer
      does not advance for the subsequent rune.
    """
    if not plain_indices:
        return []
    if not key_stream:
        raise ValueError("Keystream cannot be empty")

    mode_norm = mode.lower().strip()
    k_len = len(key_stream)
    cipher_indices: List[int] = []
    k_ptr = offset

    for p_val in plain_indices:
        k_val = key_stream[k_ptr % k_len]
        if mode_norm == "sub":
            c_val = (p_val + k_val) % M
        elif mode_norm in ("add", "variant_beaufort"):
            c_val = (p_val - k_val) % M
        elif mode_norm == "beaufort":
            c_val = (k_val - p_val) % M
        else:
            raise ValueError(f"Unsupported encryption mode '{mode}'. Use 'sub', 'add', or 'beaufort'.")

        cipher_indices.append(c_val)

        if f_skip and p_val == 0:
            # Fehu-skip: pointer does NOT advance
            pass
        else:
            k_ptr += 1

    return cipher_indices


def _safe_emit(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
    """Invoke telemetry callback safely so UI errors never abort a sweep."""
    try:
        fn(*args, **kwargs)
    except Exception:
        pass


def _normal_sf(z: float) -> float:
    """One-sided upper tail p-value under N(0, 1)."""
    return 0.5 * math.erfc(z / math.sqrt(2.0))


def _stage1_tables() -> Tuple[List[float], List[float]]:
    from ciphers.taxonomy import RUNIC_UNIGRAM_LOGP, RUNIC_BIGRAM_LOGP
    u_flat = [float(x) for x in RUNIC_UNIGRAM_LOGP]
    b_flat = [float(x) for row in RUNIC_BIGRAM_LOGP for x in row]
    return u_flat, b_flat


def scan_keystream(
    cipher_indices: List[int],
    key_stream: List[int],
    mode: str = "sub",
    f_skip: bool = False,
    step: int = 1,
    top_k: int = 5,
    source_file: str = "",
    progress_callback: Optional[Callable[[Any], None]] = None,
    cancel_event: Optional[threading.Event] = None,
    stage1_k: Optional[int] = None,
    cumulative_trials: Optional[int] = None,
    seed: int = 3301,
    alpha: float = 0.05,
) -> List[Dict[str, Any]]:
    """
    Slides over all valid offsets in key_stream with the given step using a
    Stage-1/Stage-2/Stage-3 funnel:
      - Stage 1: Branchless O(L) Z29 unigram+bigram scan (Metal GPU / C99 / Python)
                 retaining a bounded heapq of conservative top-K survivors.
      - Stage 2: Composite linguistic + Miller-Madow entropy + D_KL rescoring.
      - Stage 3: Bonferroni multiple-testing + isolated-RNG surrogate confirmation.
    """
    n_c = len(cipher_indices)
    n_k = len(key_stream)
    if n_c == 0 or n_k < n_c or top_k <= 0:
        return []

    max_offset = n_k - n_c
    mode_norm = mode.lower().strip()
    if mode_norm not in ("sub", "add", "beaufort", "variant_beaufort"):
        raise ValueError(f"Unsupported decryption mode '{mode}'. Use 'sub', 'add', or 'beaufort'.")
    mode_code = 0 if mode_norm == "sub" else (1 if mode_norm in ("add", "variant_beaufort") else 2)

    step_val = max(1, step)
    num_offsets = (max_offset // step_val) + 1
    keep_k = max(top_k, stage1_k if stage1_k is not None else 200)
    emitter = TelemetryEmitter(progress_callback) if TelemetryEmitter and progress_callback else None

    c_bytes = bytes(c % M for c in cipher_indices)
    k_bytes = bytes(k % M for k in key_stream)
    u_flat, b_flat = _stage1_tables()

    # Stage 1: High-sensitivity wide screening
    stage1_heap: Optional[List[Tuple[float, int]]] = None

    if num_offsets >= 4096 and not f_skip:
        try:
            from ciphers.metal_accel import metal_scan_running_key
            metal_hits = metal_scan_running_key(
                c_bytes, k_bytes, u_flat, b_flat,
                mode_code=mode_code, step=step_val, top_k=keep_k, cancel_event=cancel_event,
            )
            if metal_hits is not None:
                stage1_heap = metal_hits
        except Exception:
            stage1_heap = None

    if stage1_heap is None and num_offsets >= 512:
        try:
            from ciphers.native_accel import native_rk_scan_z29
            chunk_sz = 131072
            heap: List[Tuple[float, int]] = []
            idx_start = 0
            while idx_start < num_offsets:
                if cancel_event is not None and cancel_event.is_set():
                    break
                n_chunk = min(chunk_sz, num_offsets - idx_start)
                start_off = idx_start * step_val
                scores = native_rk_scan_z29(
                    c_bytes, k_bytes, start_off, n_chunk, step_val, mode_code, f_skip, u_flat, b_flat
                )
                if scores is None:
                    heap = []
                    break
                for local_i, s in enumerate(scores):
                    off = start_off + local_i * step_val
                    if len(heap) < keep_k:
                        heapq.heappush(heap, (s, off))
                    elif s > heap[0][0]:
                        heapq.heapreplace(heap, (s, off))
                idx_start += n_chunk
            if heap or idx_start >= num_offsets:
                stage1_heap = sorted(heap, key=lambda x: (-x[0], x[1]))
        except Exception:
            stage1_heap = None

    if stage1_heap is None:
        heap = []
        last_emit = time.monotonic()
        inv_n = 1.0 / n_c
        inv_nm1 = 1.0 / (n_c - 1) if n_c > 1 else 0.0

        for idx in range(num_offsets):
            if cancel_event is not None and cancel_event.is_set():
                break
            offset = idx * step_val
            if emitter:
                now = time.monotonic()
                if now - last_emit >= 0.25:
                    last_emit = now
                    _safe_emit(
                        emitter.emit_phase,
                        phase_id=1,
                        total_phases=1,
                        name=f"Running Key Scan ({source_file or 'stream'})",
                        status=PhaseStatus.PROGRESS,
                        completed=offset,
                        total=max_offset,
                        message=f"Mode: {mode_norm}, f_skip: {f_skip}",
                    )

            u_sum = 0.0
            b_sum = 0.0
            prev_p = 0
            if not f_skip:
                for i in range(n_c):
                    cv = c_bytes[i]
                    kv = k_bytes[offset + i]
                    if mode_code == 0:
                        p = (cv - kv) % M
                    elif mode_code == 1:
                        p = (cv + kv) % M
                    else:
                        p = (kv - cv) % M
                    u_sum += u_flat[p]
                    if i > 0:
                        b_sum += b_flat[prev_p * M + p]
                    prev_p = p
            else:
                k_ptr = offset
                for i in range(n_c):
                    cv = c_bytes[i]
                    kv = k_bytes[k_ptr % n_k]
                    if mode_code == 0:
                        p = (cv - kv) % M
                    elif mode_code == 1:
                        p = (cv + kv) % M
                    else:
                        p = (kv - cv) % M
                    u_sum += u_flat[p]
                    if i > 0:
                        b_sum += b_flat[prev_p * M + p]
                    prev_p = p
                    if p != 0:
                        k_ptr += 1

            s1 = u_sum if n_c == 1 else (0.3 * (u_sum * inv_n) + 0.7 * (b_sum * inv_nm1))
            if len(heap) < keep_k:
                heapq.heappush(heap, (s1, offset))
            elif s1 > heap[0][0]:
                heapq.heapreplace(heap, (s1, offset))

        stage1_heap = sorted(heap, key=lambda x: (-x[0], x[1]))

    # Isolated-PRNG surrogate baseline for Stage-3 statistical confirmation
    null_mean = -3.45
    null_std = 0.15
    try:
        rng = random.Random(seed)
        surr_scores: List[float] = []
        base_seq = list(c_bytes)
        for _ in range(25):
            rng.shuffle(base_seq)
            surr_scores.append(score_composite_runes(base_seq))
        if surr_scores:
            null_mean = sum(surr_scores) / len(surr_scores)
            var = sum((x - null_mean) ** 2 for x in surr_scores) / len(surr_scores)
            if var > 1e-12:
                null_std = math.sqrt(var)
    except Exception:
        pass

    eff_trials = max(1, cumulative_trials if cumulative_trials is not None else num_offsets)

    # Lazy Stage-2 metric helpers
    try:
        from ciphers.entropy import miller_madow_entropy
    except Exception:
        miller_madow_entropy = None
    try:
        from ciphers.al_kindi import kl_divergence_english
    except Exception:
        kl_divergence_english = None

    # Stage 2 & Stage 3: Multi-metric rescoring & confirmation on Stage-1 survivors only
    rescored: List[Tuple[float, Dict[str, Any]]] = []
    for s1_score, offset in stage1_heap:
        if cancel_event is not None and cancel_event.is_set():
            break

        if not f_skip:
            sub_key = k_bytes[offset:offset + n_c]
            if mode_code == 0:
                plain_indices = [(c - k) % M for c, k in zip(c_bytes, sub_key)]
            elif mode_code == 1:
                plain_indices = [(c + k) % M for c, k in zip(c_bytes, sub_key)]
            else:
                plain_indices = [(k - c) % M for c, k in zip(c_bytes, sub_key)]
        else:
            plain_indices = []
            k_ptr = offset
            for cv in c_bytes:
                kv = k_bytes[k_ptr % n_k]
                if mode_code == 0:
                    p_val = (cv - kv) % M
                elif mode_code == 1:
                    p_val = (cv + kv) % M
                else:
                    p_val = (kv - cv) % M
                plain_indices.append(p_val)
                if p_val != 0:
                    k_ptr += 1

        comp_score = score_composite_runes(plain_indices)
        rune_str = "".join(index_to_rune(p) for p in plain_indices)
        latin_str = decode_runes(rune_str)
        plain_str = DecodedString(latin_str, rune_str)
        passed = bool(comp_score >= GATEKEEPER_THRESHOLD)

        z_score = (comp_score - null_mean) / null_std if null_std > 1e-6 else 0.0
        p_raw = _normal_sf(z_score)
        p_adj = min(1.0, p_raw * eff_trials)

        if passed and p_adj <= alpha and z_score >= 3.0:
            verdict = "CONFIRMED"
        elif passed or z_score >= 2.0:
            verdict = "CANDIDATE"
        else:
            verdict = "BORDERLINE"

        h_mm = round(miller_madow_entropy(rune_str, alphabet_size=M), 4) if miller_madow_entropy else None
        kl_val = kl_divergence_english(latin_str) if (kl_divergence_english and latin_str) else None
        d_kl = round(kl_val, 4) if (kl_val is not None and math.isfinite(kl_val)) else None

        cand_id = hashlib.sha256(
            f"{source_file}:{mode_norm}:{f_skip}:{offset}:{n_c}".encode("utf-8")
        ).hexdigest()[:16]

        interrupter_mode = "PLAINTEXT_PAUSE" if f_skip else "NONE"
        cand = {
            "candidate_id": cand_id,
            "offset": offset,
            "mode": mode,
            "f_skip": f_skip,
            "interrupter_mode": interrupter_mode,
            "score": round(comp_score, 4),
            "stage1_score": round(s1_score, 4),
            "passed": passed,
            "verdict": verdict,
            "trials_N": eff_trials,
            "seed": seed,
            "p_value_raw": p_raw,
            "p_value_corrected": p_adj,
            "cipher_params": {
                "family": "running_key",
                "mode": mode_norm,
                "key_or_offset": offset,
                "source_file": source_file,
                "f_skip": f_skip,
                "interrupter_mode": interrupter_mode,
                "interrupt_mask": None,
            },
            "stage2_metrics": {
                "composite": round(comp_score, 4),
                "h_mm": h_mm,
                "d_kl": d_kl,
                "z_score": round(z_score, 2),
            },
            "plain_indices": plain_indices,
            "runes": rune_str,
            "plaintext": str(plain_str),
            "plaintext_preview": latin_str[:80],
        }
        rescored.append((comp_score, cand))

        if passed and emitter:
            _safe_emit(
                emitter.emit_candidate,
                candidate_id=f"rk_{source_file}_{offset}_{mode_norm}_{f_skip}",
                method=f"RUNNING_KEY_{mode_norm.upper()}_{'FSKIP' if f_skip else 'NO_SKIP'}",
                key=f"Offset {offset} ({source_file})",
                score=round(comp_score, 4),
                threshold=GATEKEEPER_THRESHOLD,
                plaintext_preview=latin_str[:80],
                z_score=round(z_score, 2),
            )

    if rescored:
        try:
            from ciphers.rust_accel import is_rust_available
            if is_rust_available():
                from ciphers.spectral_masc import build_high_order_z29_lm
                lm_obj = build_high_order_z29_lm(order=5, cache_dir=None)
                rust_lm = getattr(lm_obj, "_rust_lm", None)
                if rust_lm is not None and hasattr(rust_lm, "score_batch_par"):
                    par_scores = rust_lm.score_batch_par([c["plain_indices"] for _, c in rescored])
                    for (_, cand_item), lm_sc in zip(rescored, par_scores):
                        cand_item["rust_lm_score"] = round(float(lm_sc), 4)
        except Exception:
            pass

    rescored.sort(key=lambda x: (-x[0], x[1]["offset"]))
    return [c for _, c in rescored[:top_k]]


def scan_reference_file(
    cipher_indices: List[int],
    file_path: str,
    modes: Optional[List[str]] = None,
    f_skips: Optional[List[bool]] = None,
    step: int = 1,
    top_k: int = 5,
    progress_callback: Optional[Callable[[Any], None]] = None,
    cancel_event: Optional[threading.Event] = None,
    dedup_db_path: Optional[str] = None,
    force_rerun: bool = False,
    scorer_version: str = "v1",
    page_id: str = "unknown",
    alphabet_shift: int = 0,
) -> List[Dict[str, Any]]:
    """
    Scans a reference text file as a running key against the given cipher indices
    across specified modes and f_skip options, with optional O(1) batch-digest dedup.
    """
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Reference file not found: {file_path}")

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()

    key_stream = text_to_rune_indices(content)
    if not key_stream or len(key_stream) < len(cipher_indices):
        return []
    shift_mod = int(alphabet_shift) % M
    scan_stream = [(k + shift_mod) % M for k in key_stream] if shift_mod != 0 else key_stream

    if modes is None:
        modes = ["sub", "add", "beaufort"]
    if f_skips is None:
        f_skips = [False]

    all_candidates: List[Dict[str, Any]] = []
    fname = os.path.basename(file_path)
    emitter = TelemetryEmitter(progress_callback) if TelemetryEmitter and progress_callback else None

    if dedup_db_path:
        from agents.ledger import (
            compute_batch_digest,
            has_sweep_run,
            record_sweep_summary_and_candidates,
        )
        c_digest = hashlib.sha256(bytes(c % M for c in cipher_indices)).hexdigest()
        k_digest = hashlib.sha256(bytes(k % M for k in key_stream)).hexdigest()
        end_offset = len(key_stream) - len(cipher_indices)
        num_offsets = (end_offset // max(1, step)) + 1

    for m in modes:
        if cancel_event is not None and cancel_event.is_set():
            break
        for fs in f_skips:
            if cancel_event is not None and cancel_event.is_set():
                break

            batch_digest = None
            if dedup_db_path:
                batch_digest = compute_batch_digest(
                    page=page_id,
                    cipher_family="running_key",
                    mode=m,
                    f_skip=fs,
                    source_digest=k_digest,
                    ciphertext_digest=c_digest,
                    start_offset=0,
                    end_offset=end_offset,
                    step=max(1, step),
                    alphabet_shift=alphabet_shift,
                    scorer_version=scorer_version,
                    top_k=top_k,
                    interrupter_mode="PLAINTEXT_PAUSE" if fs else "NONE",
                )
                if not force_rerun and has_sweep_run(batch_digest, db_path=dedup_db_path):
                    if emitter:
                        _safe_emit(
                            emitter.emit_calc,
                            stage="Running Key Dedup Skip",
                            module="running_key",
                            formula="O(1) batch_digest match in sweep_summaries",
                            inputs={"source": fname, "mode": m, "f_skip": fs, "skipped_dedup": True, "skipped_offsets": num_offsets, "batch_digest": batch_digest},
                            result="Skipped previously completed sweep",
                            verdict="INFO",
                        )
                    continue

            t_start = time.perf_counter()
            res = scan_keystream(
                cipher_indices=cipher_indices,
                key_stream=scan_stream,
                mode=m,
                f_skip=fs,
                step=step,
                top_k=top_k,
                source_file=fname,
                progress_callback=progress_callback,
                cancel_event=cancel_event,
            )
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0
            for c in res:
                c["source_file"] = fname
                c["file_path"] = file_path
                all_candidates.append(c)

            if dedup_db_path and batch_digest and (cancel_event is None or not cancel_event.is_set()):
                record_sweep_summary_and_candidates(
                    page=page_id,
                    sweep_meta={
                        "cipher_family": "running_key",
                        "mode": m,
                        "f_skip": fs,
                        "source_file": fname,
                        "trials_N": num_offsets,
                        "seed": 3301,
                        "runtime_ms": round(elapsed_ms, 2),
                    },
                    candidates=res,
                    db_path=dedup_db_path,
                    batch_digest=batch_digest,
                    status="completed",
                    completed_offsets=num_offsets,
                )

    all_candidates.sort(key=lambda x: -x["score"])
    return all_candidates[:top_k]


def scan_reference_directory(
    cipher_indices: List[int],
    ref_dir: str = REFERENCE_DIR,
    modes: Optional[List[str]] = None,
    f_skips: Optional[List[bool]] = None,
    step: int = 1,
    top_k: int = 5,
    progress_callback: Optional[Callable[[Any], None]] = None,
    cancel_event: Optional[threading.Event] = None,
    dedup_db_path: Optional[str] = None,
    force_rerun: bool = False,
    scorer_version: str = "v1",
    page_id: str = "unknown",
    alphabet_shift: int = 0,
) -> List[Dict[str, Any]]:
    """
    Scans all text files in reference directory across modes and f_skip settings.
    """
    if not os.path.exists(ref_dir):
        return []

    emitter = TelemetryEmitter(progress_callback) if TelemetryEmitter and progress_callback else None
    if emitter:
        emitter.emit_calc(
            stage="Running Key Directory Scan",
            module="running_key",
            formula="Decryption: c_i +/- k_i (mod 29); gatekeeper: score >= GATEKEEPER_THRESHOLD",
            inputs={"ref_dir": ref_dir, "threshold": GATEKEEPER_THRESHOLD, "step": step, "modes": modes or ["sub", "add", "beaufort"]},
            result=f"Scanning directory {ref_dir}",
            verdict="INFO",
        )

    all_candidates: List[Dict[str, Any]] = []
    files = [f for f in sorted(os.listdir(ref_dir)) if f.endswith(".txt")]
    total_files = len(files)
    cumulative_trials = 0
    eff_modes = modes if modes is not None else ["sub", "add", "beaufort"]
    eff_f_skips = f_skips if f_skips is not None else [False]
    n_passes_per_file = len(eff_modes) * len(eff_f_skips)
    step_val = max(1, step)

    for f_idx, fname in enumerate(files):
        if cancel_event is not None and cancel_event.is_set():
            if emitter:
                _safe_emit(emitter.emit_phase, 1, 1, "Running Key Scan", PhaseStatus.CANCELLED, message="Scan cancelled")
            break
        if emitter:
            _safe_emit(
                emitter.emit_phase,
                phase_id=1,
                total_phases=1,
                name="Running Key Directory Scan",
                status=PhaseStatus.PROGRESS,
                completed=f_idx,
                total=total_files,
                message=f"Scanning file {fname} ({f_idx+1}/{total_files})",
            )
        fpath = os.path.join(ref_dir, fname)
        file_results = scan_reference_file(
            cipher_indices=cipher_indices,
            file_path=fpath,
            modes=modes,
            f_skips=f_skips,
            step=step,
            top_k=top_k,
            progress_callback=progress_callback,
            cancel_event=cancel_event,
            dedup_db_path=dedup_db_path,
            force_rerun=force_rerun,
            scorer_version=scorer_version,
            page_id=page_id,
            alphabet_shift=alphabet_shift,
        )
        # Count total trials across all (mode, f_skip) passes for Bonferroni correction.
        if file_results:
            seen_passes: Dict[Tuple[Any, Any], int] = {}
            for c in file_results:
                pk = (c.get("mode"), c.get("f_skip"))
                if pk not in seen_passes:
                    seen_passes[pk] = int(c.get("trials_N", 0) or 0)
            reported_sum = sum(seen_passes.values())
            missing_passes = max(0, n_passes_per_file - len(seen_passes))
            if missing_passes > 0 and seen_passes:
                reported_sum += missing_passes * max(seen_passes.values())
            cumulative_trials += reported_sum
            all_candidates.extend(file_results)
        elif not dedup_db_path or force_rerun:
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as _rf:
                    _klen = len(text_to_rune_indices(_rf.read()))
                if _klen >= len(cipher_indices):
                    cumulative_trials += (((_klen - len(cipher_indices)) // step_val) + 1) * n_passes_per_file
            except OSError:
                pass

    if cumulative_trials > 0:
        for cand in all_candidates:
            cand["trials_N"] = cumulative_trials
            p_raw = float(cand.get("p_value_raw", 1.0))
            p_adj = min(1.0, p_raw * cumulative_trials)
            cand["p_value_corrected"] = p_adj
            z_val = float((cand.get("stage2_metrics") or {}).get("z_score", 0.0))
            if cand.get("passed") and p_adj <= 0.05 and z_val >= 3.0:
                cand["verdict"] = "CONFIRMED"
            elif cand.get("passed") or z_val >= 2.0:
                cand["verdict"] = "CANDIDATE"
            else:
                cand["verdict"] = "BORDERLINE"

    all_candidates.sort(key=lambda x: -x["score"])
    if emitter:
        _safe_emit(
            emitter.emit_phase,
            phase_id=1,
            total_phases=1,
            name="Running Key Directory Scan",
            status=PhaseStatus.COMPLETED,
            completed=total_files,
            total=total_files,
            message="Scan complete",
        )
    return all_candidates[:top_k]


def log_running_key_attempt_to_ledger(
    page: str,
    source_text: str,
    mode: str,
    f_skip: bool,
    offset: int,
    score: float,
    plaintext: str,
    passed: bool,
    db_path: Optional[str] = None,
) -> bool:
    """
    Records a running-key cryptanalytic evaluation in the persistent SQLite ledger.
    """
    imode = "PLAINTEXT_PAUSE" if f_skip else "NONE"
    parameters = {
        "source_text": os.path.basename(source_text),
        "mode": mode,
        "f_skip": f_skip,
        "interrupter_mode": imode,
        "offset": offset,
    }
    input_digest = hashlib.sha256(
        f"{os.path.basename(source_text)}:{mode}:{f_skip}:{offset}:{len(plaintext)}".encode("utf-8")
    ).hexdigest()[:16]

    try:
        from agents.ledger import log_canonical_attempt
        logged = log_canonical_attempt(
            page=page,
            method="running_key",
            parameters=parameters,
            input_digest=input_digest,
            score=score,
            passed=passed,
            result_preview=plaintext[:200],
            db_path=db_path,
            interrupter_mode=imode,
        )
        return logged
    except Exception:
        return False
