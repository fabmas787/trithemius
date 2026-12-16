"""
Taxonomy — Advanced Liber Primus Cryptanalytic Suite.
Implements the full cryptanalytic taxonomy for recovering keys and detecting English-like
structure over the GF(29) linear channel:
1. Calibrated GF(29) Runic Language Model & Scoring
2. Comprehensive Triage Statistics (IC, normalized kappa, bigram IC, conditional entropy, word length)
3. Multi-Metric Key Length Estimation (Kasiski weighted GCD, difference periodogram comb, column IoC)
4. Separable Per-Column Solver (T-table trick, MIC alignment, gauge resolution, coupled hill climbing)
5. Dictionary & Structured Candidate Search with O(m) T-table lookups
6. Known-Plaintext & Crib Dragging (Berlekamp-Massey over GF(29), finite differences, stream hash bank)
7. Deterministic Stream Sweeps (primes, totients, Fibonacci, counters with Fehu skip)
8. Deep Sweeps (affine mod 29, autokey, cross-page running key)
9. Statistical Significance & Surrogate Shuffle Testing (Monte Carlo null distribution & Z-score)
10. Automatic Deduplication & Ledger Persistence via agents/ledger.py
"""

from collections import Counter, deque
from functools import lru_cache
import hashlib
import json
import math
import os
import random
import re
import statistics
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

try:
    import numpy as np
except ImportError:
    np = None

try:
    from ciphers.telemetry import (
        TelemetryEmitter,
        PhaseStatus,
        CalcStepEvent,
        CandidateEvent,
        CandidateUpdateEvent,
    )
except ImportError:
    TelemetryEmitter = None
    PhaseStatus = None
    CalcStepEvent = None
    CandidateEvent = None
    CandidateUpdateEvent = None

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(CURRENT_DIR)
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

try:
    from ciphers.agrippa import (
        INDEX_BY_RUNE,
        decode_runes,
        index_to_rune,
        is_prime,
        latin_to_rune,
    )
    from ciphers.interrupter import (
        InterrupterConfig,
        KOAN2_F_SKIP_POSITIONS,
        WELCOME_F_SKIP_POSITIONS,
        canonical_key_shifts,
        rune_vigenere_decode_f_skip,
        analyze_f_skip_periodicity,
    )
    from ciphers.kasiski import prime_totient_stream_decode
    from ciphers.lagcoinc import passes_sinkov_columnar_ioc_gate
    from ciphers.nist_f29 import norm_ppf
    from ciphers.unicity import classify_unicity, max_unconstrained_periodic_key_length
    from ciphers.eprocess import (
        binomial_mixture_wealth,
        gpd_tail_pvalue,
        sequential_mc_betting,
        ulr_besag_clifford_evalue,
    )
except ImportError:
    from agrippa import (
        INDEX_BY_RUNE,
        decode_runes,
        index_to_rune,
        is_prime,
        latin_to_rune,
    )
    from interrupter import (
        InterrupterConfig,
        KOAN2_F_SKIP_POSITIONS,
        WELCOME_F_SKIP_POSITIONS,
        canonical_key_shifts,
        rune_vigenere_decode_f_skip,
        analyze_f_skip_periodicity,
    )
    from kasiski import prime_totient_stream_decode
    from lagcoinc import passes_sinkov_columnar_ioc_gate
    from nist_f29 import norm_ppf
    from unicity import classify_unicity, max_unconstrained_periodic_key_length
    from eprocess import (
        binomial_mixture_wealth,
        gpd_tail_pvalue,
        sequential_mc_betting,
        ulr_besag_clifford_evalue,
    )

try:
    from ciphers.segmentation import segment_latin_viterbi
except ImportError:
    try:
        from segmentation import segment_latin_viterbi
    except ImportError:
        segment_latin_viterbi = None

try:
    from ciphers.spectral_masc import build_high_order_z29_lm
except ImportError:
    try:
        from spectral_masc import build_high_order_z29_lm
    except ImportError:
        build_high_order_z29_lm = None

try:
    from agents.ledger import (
        log_canonical_attempt,
        count_attempts,
        record_attempts_batch,
        get_tested_words,
        evaluate_and_record_donation_elond,
        InMemoryDonationStream,
    )
except ImportError:
    log_canonical_attempt = None
    count_attempts = None
    record_attempts_batch = None
    get_tested_words = None
    evaluate_and_record_donation_elond = None
    InMemoryDonationStream = None

try:
    from ciphers.lexicon import (
        SACRED_CANONICAL_WORDS,
        get_master_dictionary,
        get_extended_dictionary,
        generate_all_key_variants,
        compute_beaufort_t_table,
        LEXICON_INDEX,
        get_rotated_vocabulary,
        get_rotated_crib_plan,
        dedupe_words_by_runes,
    )
except ImportError:
    try:
        from lexicon import (
            SACRED_CANONICAL_WORDS,
            get_master_dictionary,
            get_extended_dictionary,
            generate_all_key_variants,
            compute_beaufort_t_table,
            LEXICON_INDEX,
            get_rotated_vocabulary,
            get_rotated_crib_plan,
            dedupe_words_by_runes,
        )
    except ImportError:
        SACRED_CANONICAL_WORDS = None
        get_master_dictionary = None
        get_extended_dictionary = None
        generate_all_key_variants = None
        compute_beaufort_t_table = None
        LEXICON_INDEX = None
        get_rotated_vocabulary = None
        get_rotated_crib_plan = None
        dedupe_words_by_runes = None

try:
    from ciphers.metal_accel import (
        is_metal_available,
        get_metal_device_info,
        metal_score_keys_batch,
        metal_sweep_2words,
        metal_scan_running_key,
    )
except ImportError:
    try:
        from metal_accel import (
            is_metal_available,
            get_metal_device_info,
            metal_score_keys_batch,
            metal_sweep_2words,
            metal_scan_running_key,
        )
    except ImportError:
        is_metal_available = lambda: False
        get_metal_device_info = lambda: {"available": False}
        metal_score_keys_batch = None
        metal_sweep_2words = None
        metal_scan_running_key = None

try:
    from ciphers.native_accel import (
        is_native_available,
        native_score_trigram_batch,
        native_score_z29_batch,
        native_rk_scan_z29,
    )
except ImportError:
    try:
        from native_accel import (
            is_native_available,
            native_score_trigram_batch,
            native_score_z29_batch,
            native_rk_scan_z29,
        )
    except ImportError:
        is_native_available = lambda: False
        native_score_trigram_batch = None
        native_score_z29_batch = None
        native_rk_scan_z29 = None

try:
    from ciphers.rust_accel import (
        is_rust_available,
        rust_viterbi_f_skip,
        rust_viterbi_f_skip_topk,
    )
except ImportError:
    try:
        from rust_accel import (  # type: ignore[no-redef]
            is_rust_available,
            rust_viterbi_f_skip,
            rust_viterbi_f_skip_topk,
        )
    except ImportError:
        is_rust_available = lambda: False  # type: ignore[assignment]
        rust_viterbi_f_skip = None  # type: ignore[assignment]
        rust_viterbi_f_skip_topk = None  # type: ignore[assignment]

try:
    from ciphers.difference import (
        generate_sequence as diff_generate_sequence,
    )
except ImportError:
    try:
        from difference import (
            generate_sequence as diff_generate_sequence,
        )
    except ImportError:
        diff_generate_sequence = None

try:
    from ciphers.solvers_ext import (
        solve_stream_selective_fskip,
        sweep_autokey_z29,
        sweep_transposition_z29,
        solve_masc_z29,
        sweep_progressive_and_word_reset_z29,
    )
except ImportError:
    try:
        from solvers_ext import (
            solve_stream_selective_fskip,
            sweep_autokey_z29,
            sweep_transposition_z29,
            solve_masc_z29,
            sweep_progressive_and_word_reset_z29,
        )
    except ImportError:
        solve_stream_selective_fskip = None
        sweep_autokey_z29 = None
        sweep_transposition_z29 = None
        solve_masc_z29 = None
        sweep_progressive_and_word_reset_z29 = None

try:
    from ciphers.ane_engine import (
        is_ane_available,
        get_ane_device_info,
        score_candidate_naturalness_neural,
    )
except ImportError:
    try:
        from ane_engine import (
            is_ane_available,
            get_ane_device_info,
            score_candidate_naturalness_neural,
        )
    except ImportError:
        is_ane_available = lambda: False
        get_ane_device_info = lambda: {"available": False}
        score_candidate_naturalness_neural = None

M = 29  # Galois field GF(29)


# =============================================================================
# 1. Calibrated GF(29) Runic Language Model
# =============================================================================

# Verified English Plaintext from Liber Primus Solved Pages & Canonical Sources
SOLVED_LP_PLAINTEXTS = [
    # Page 0: Welcome
    "WELCOME PILGRIMS TO THIS GREAT JOURNEY A WARNING BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE TEST THE KNOWLEDGE FIND YOUR TRUTH EXPERIENCE YOUR DEATH DO NOT EDIT OR CHANGE THIS BOOK OR THE MESSAGE CONTAINED WITHIN EITHER THE WORDS OR THEIR NUMBERS FOR ALL IS SACRED",
    # Sacred Axioms: Some Wisdom
    "SOME WISDOM THE PRIMES ARE SACRED THE TOTIENT FUNCTION IS SACRED ALL THINGS SHOULD BE PARED TO THEIR SIMPLEST STATE",
    # Page 57: A Warning
    "A WARNING PRIMES ARE THE SACRED BUILDING BLOCKS COMPOSITES CAN BE FACTORED DO NOT LOSE THE PATH",
    # Page 73: An End
    "AN END WITHIN THE DEEP WEB THERE EXISTS A PAGE THAT HASHES TO IT IS THE OBJECT OF THE PILGRIMAGE",
    # Koans
    "A KOAN DURING A LESSON THE MASTER EXPLAINED THE SACRED CODE TO HIS STUDENTS",
    "AN AMASSING OF INFORMATION IS NOT AN AMASSING OF WISDOM",
    "THE LOSS OF INNOCENCE IS THE INEVITABLE DESTINY OF MAN",
    # Cicero / Cicada Philosophical Foundations
    "ALL THINGS ARE CONNECTED CIRCUMFERENCE AND CENTER ARE ONE PRIMES ARE THE ARCHITECTURE OF REALITY",
]

# Standard high-frequency English terms mapped to Liber Primus vocabulary
CANONICAL_CRIBS = [
    "WELCOME", "PILGRIM", "PILGRIMS", "SACRED", "PRIME", "PRIMES",
    "TOTIENT", "WISDOM", "TRUTH", "KNOWLEDGE", "BELIEVE", "DIVINITY",
    "CIRCUMFERENCE", "FIRFUMFERENFE", "WARNING", "DEATH", "MASTER",
    "NOTHING", "MESSAGE", "WORDS", "NUMBERS", "SIMPLEST", "STATE",
    "PATH", "END", "DEEP", "WEB", "OBJECT", "PILGRIMAGE"
]


def _build_calibrated_model() -> Tuple[List[float], List[List[float]], List[List[List[float]]], Set[str], Set[str]]:
    """
    Constructs calibrated GF(29) Futhorc unigram, hybrid bigram, and hybrid trigram log-probability distributions.
    Interpolates verified Liber Primus solved plaintexts with background reference literature:
    P_hybrid = 0.35 * P_lp + 0.65 * P_bg.
    Caches P_bg (v2 schema) to vectordb/z29_background_bigrams.json with file metadata verification.
    """
    unigram_counts = [1.0] * M  # add-1 smoothing
    lp_bigram_counts = [[0.1] * M for _ in range(M)]  # add-0.1 smoothing
    lp_trigram_counts = [[[0.0] * M for _ in range(M)] for _ in range(M)]

    for pt in SOLVED_LP_PLAINTEXTS:
        runes = latin_to_rune(pt)
        indices = [INDEX_BY_RUNE[c] for c in runes if c in INDEX_BY_RUNE]
        for idx in indices:
            unigram_counts[idx] += 2.0  # Weight solved LP text higher
        for i in range(len(indices) - 1):
            lp_bigram_counts[indices[i]][indices[i + 1]] += 2.0
        for i in range(len(indices) - 2):
            lp_trigram_counts[indices[i]][indices[i + 1]][indices[i + 2]] += 2.0

    # Also augment with standard English frequency distribution mapped to Futhorc
    english_letter_freq = {
        'E': 12.7, 'T': 9.1, 'A': 8.2, 'O': 7.5, 'I': 7.0, 'N': 6.7, 'S': 6.3,
        'H': 6.1, 'R': 6.0, 'D': 4.3, 'L': 4.0, 'C': 2.8, 'U': 2.8, 'M': 2.4,
        'W': 2.4, 'F': 2.2, 'G': 2.0, 'Y': 2.0, 'P': 1.9, 'B': 1.5, 'V': 1.0,
        'K': 0.8, 'J': 0.15, 'X': 0.15, 'Q': 0.1, 'Z': 0.07,
    }
    for letter, freq in english_letter_freq.items():
        r = latin_to_rune(letter)
        for ch in r:
            if ch in INDEX_BY_RUNE:
                unigram_counts[INDEX_BY_RUNE[ch]] += freq

    total_unigrams = sum(unigram_counts)
    unigram_logp = [math.log(c / total_unigrams) for c in unigram_counts]

    # 1. P_lp(r2 | r1) and P_lp_3(r3 | r1, r2)
    p_lp: List[List[float]] = []
    for row in lp_bigram_counts:
        row_tot = sum(row)
        p_lp.append([c / row_tot for c in row])

    p_lp_3: List[List[List[float]]] = []
    for r1 in range(M):
        plane = []
        for r2 in range(M):
            row_counts = lp_trigram_counts[r1][r2]
            # Dirichlet back-off prior toward P_lp(r3 | r2)
            seeded = [row_counts[r3] + 0.05 * p_lp[r2][r3] + 1e-4 for r3 in range(M)]
            row_tot = sum(seeded)
            plane.append([c / row_tot for c in seeded])
        p_lp_3.append(plane)

    # 2. P_bg(r2 | r1) & P_bg_3(r3 | r1, r2) from cached v2 JSON or corpus/reference_texts/
    ref_dir = os.path.join(BASE_DIR, "corpus", "reference_texts")
    cache_path = os.path.join(BASE_DIR, "vectordb", "z29_background_bigrams.json")

    p_bg = None
    p_bg_3 = None
    smoothing_bg = 0.05
    weights_hybrid = [0.35, 0.65]
    txt_files: List[str] = []
    file_meta: List[List[Any]] = []
    if os.path.isdir(ref_dir):
        txt_files = sorted(os.path.join(ref_dir, f) for f in os.listdir(ref_dir) if f.endswith(".txt"))
        for p in txt_files:
            try:
                st = os.stat(p)
                file_meta.append([os.path.basename(p), int(st.st_size), int(st.st_mtime_ns)])
            except OSError:
                pass

    if os.path.isfile(cache_path):
        try:
            with open(cache_path, "r", encoding="utf-8") as fp:
                cached = json.load(fp)
            if (
                isinstance(cached, dict)
                and cached.get("schema_version") == 3
                and cached.get("files") == file_meta
                and cached.get("smoothing") == smoothing_bg
                and cached.get("weights") == weights_hybrid
                and isinstance(cached.get("matrix"), list)
                and len(cached["matrix"]) == M
                and isinstance(cached.get("trigram_matrix"), list)
                and len(cached["trigram_matrix"]) == M
            ):
                p_bg = cached["matrix"]
                p_bg_3 = cached["trigram_matrix"]
        except Exception:
            p_bg = None
            p_bg_3 = None

    if p_bg is None or p_bg_3 is None:
        bg_counts = [[smoothing_bg] * M for _ in range(M)]
        if np is not None:
            bg3_counts = np.zeros((M, M, M), dtype=np.float64)
        else:
            bg3_counts = [[[0.0] * M for _ in range(M)] for _ in range(M)]

        for p in txt_files:
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as fp:
                    text = fp.read()
                runes = latin_to_rune(text)
                indices = [INDEX_BY_RUNE[c] for c in runes if c in INDEX_BY_RUNE]
                if len(indices) >= 2:
                    if np is not None:
                        arr = np.asarray(indices, dtype=np.int64)
                        np.add.at(bg3_counts, (arr[:-2], arr[1:-1], arr[2:]), 1.0)
                        pairs = arr[:-1] * M + arr[1:]
                        bc = np.bincount(pairs, minlength=M * M).reshape((M, M))
                        for r1 in range(M):
                            for r2 in range(M):
                                bg_counts[r1][r2] += float(bc[r1, r2])
                    else:
                        for i in range(len(indices) - 1):
                            bg_counts[indices[i]][indices[i + 1]] += 1.0
                        for i in range(len(indices) - 2):
                            bg3_counts[indices[i]][indices[i + 1]][indices[i + 2]] += 1.0
            except Exception:
                pass

        p_bg = []
        for row in bg_counts:
            row_tot = sum(row)
            p_bg.append([c / row_tot for c in row])

        if np is not None:
            p_bg_np = np.asarray(p_bg, dtype=np.float64)
            bg3_seeded = bg3_counts + 0.05 * p_bg_np[None, :, :] + 1e-4
            bg3_norm = bg3_seeded / bg3_seeded.sum(axis=2, keepdims=True)
            p_bg_3 = bg3_norm.tolist()
        else:
            p_bg_3 = []
            for r1 in range(M):
                plane = []
                for r2 in range(M):
                    row_c = bg3_counts[r1][r2]
                    seeded = [row_c[r3] + 0.05 * p_bg[r2][r3] + 1e-4 for r3 in range(M)]
                    rt = sum(seeded)
                    plane.append([c / rt for c in seeded])
                p_bg_3.append(plane)

        # Write v2 cache to disk
        try:
            os.makedirs(os.path.dirname(cache_path), exist_ok=True)
            with open(cache_path, "w", encoding="utf-8") as fp:
                json.dump(
                    {
                        "schema_version": 3,
                        "files": file_meta,
                        "smoothing": smoothing_bg,
                        "weights": weights_hybrid,
                        "matrix": p_bg,
                        "trigram_matrix": p_bg_3,
                    },
                    fp,
                )
        except Exception:
            pass

    # 3. Hybrid interpolation: P_hybrid = 0.35 * P_lp + 0.65 * P_bg
    w_lp, w_bg = weights_hybrid
    bigram_logp: List[List[float]] = []
    for r in range(M):
        row = []
        for c in range(M):
            p_h = w_lp * p_lp[r][c] + w_bg * p_bg[r][c]
            row.append(math.log(max(1e-12, p_h)))
        bigram_logp.append(row)

    if np is not None:
        p_h3 = w_lp * np.asarray(p_lp_3, dtype=np.float64) + w_bg * np.asarray(p_bg_3, dtype=np.float64)
        trigram_logp = np.log(np.maximum(1e-12, p_h3)).tolist()
    else:
        trigram_logp = []
        for r1 in range(M):
            plane = []
            for r2 in range(M):
                plane.append([
                    math.log(max(1e-12, w_lp * p_lp_3[r1][r2][r3] + w_bg * p_bg_3[r1][r2][r3]))
                    for r3 in range(M)
                ])
            trigram_logp.append(plane)

    # Canonical rune words
    rune_lexicon = set()
    for word in CANONICAL_CRIBS:
        rune_word = "".join(c for c in latin_to_rune(word) if c in INDEX_BY_RUNE)
        if rune_word:
            rune_lexicon.add(rune_word)

    return unigram_logp, bigram_logp, trigram_logp, rune_lexicon, set(CANONICAL_CRIBS)


RUNIC_UNIGRAM_LOGP, RUNIC_BIGRAM_LOGP, RUNIC_TRIGRAM_LOGP, CANONICAL_RUNE_WORDS, CANONICAL_LATIN_WORDS = _build_calibrated_model()
CALIBRATED_EXPECTED_IOC = sum(math.exp(lp) ** 2 for lp in RUNIC_UNIGRAM_LOGP)
_UNIGRAM_FLAT: List[float] = list(RUNIC_UNIGRAM_LOGP)
_BIGRAM_FLAT: List[float] = [v for row in RUNIC_BIGRAM_LOGP for v in row]
RUNIC_UNIGRAM_NP = np.asarray(RUNIC_UNIGRAM_LOGP, dtype=np.float64) if np is not None else None
RUNIC_BIGRAM_NP = np.asarray(RUNIC_BIGRAM_LOGP, dtype=np.float64) if np is not None else None
RUNIC_TRIGRAM_NP = np.asarray(RUNIC_TRIGRAM_LOGP, dtype=np.float64) if np is not None else None


def clean_runes_to_indices(text: str) -> List[int]:
    """Extract integer indices (0..28) for all recognized runes in text."""
    if not text:
        return []
    has_runes = any(c in INDEX_BY_RUNE for c in text)
    rune_str = text if has_runes else latin_to_rune(text)
    return [INDEX_BY_RUNE[c] for c in rune_str if c in INDEX_BY_RUNE]


def indices_to_runes(indices: List[int]) -> str:
    """Convert integer indices (0..28) to runic Unicode string."""
    return "".join(index_to_rune(i % M) for i in indices)


def score_unigram(indices: List[int]) -> float:
    """Average unigram log-likelihood per rune under calibrated model."""
    if not indices:
        return -999.0
    if np is not None and RUNIC_UNIGRAM_NP is not None and len(indices) >= 16:
        arr = np.asarray(indices, dtype=np.int64) % M
        return float(RUNIC_UNIGRAM_NP[arr].mean())
    return sum(RUNIC_UNIGRAM_LOGP[i % M] for i in indices) / len(indices)


def score_bigram(indices: List[int]) -> float:
    """Average bigram log-likelihood per transition under calibrated model."""
    n = len(indices)
    if n < 2:
        return score_unigram(indices)
    if np is not None and RUNIC_BIGRAM_NP is not None and n >= 16:
        arr = np.asarray(indices, dtype=np.int64) % M
        return float(RUNIC_BIGRAM_NP[arr[:-1], arr[1:]].mean())
    total = sum(RUNIC_BIGRAM_LOGP[indices[i] % M][indices[i + 1] % M] for i in range(n - 1))
    return total / (n - 1)


def score_trigram(indices: List[int]) -> float:
    """Average trigram log-likelihood per 3-rune window under calibrated model."""
    n = len(indices)
    if n < 3:
        return score_bigram(indices)
    if np is not None and RUNIC_TRIGRAM_NP is not None and n >= 16:
        arr = np.asarray(indices, dtype=np.int64) % M
        return float(RUNIC_TRIGRAM_NP[arr[:-2], arr[1:-1], arr[2:]].mean())
    total = sum(
        RUNIC_TRIGRAM_LOGP[indices[i] % M][indices[i + 1] % M][indices[i + 2] % M]
        for i in range(n - 2)
    )
    return total / (n - 2)


@lru_cache(maxsize=1)
def _get_trigram_flat() -> Union[List[float], Any]:
    """Lazily flatten the 29x29x29 trigram table for native batch scoring."""
    if np is not None and RUNIC_TRIGRAM_NP is not None:
        return np.ascontiguousarray(RUNIC_TRIGRAM_NP, dtype=np.float64).ravel()
    return [v for plane in RUNIC_TRIGRAM_LOGP for row in plane for v in row]


@lru_cache(maxsize=1)
def _get_ac_automaton() -> Dict[str, Any]:
    """Lazily build and cache the Aho-Corasick DFA over Z_29 for canonical rune words (len >= 3)."""
    words = sorted(w for w in CANONICAL_RUNE_WORDS if len(w) >= 3)
    num_words = len(words)
    if num_words == 0:
        return {
            "num_words": 0,
            "ac_next_py": (0,) * M,
            "ac_out_off_py": (0, 0),
            "ac_out_words_py": (),
            "word_weights_py": (),
            "ac_next_np": None,
            "ac_out_off_np": None,
            "ac_out_words_np": None,
            "word_weights_np": None,
        }

    next_table: List[List[int]] = [[-1] * M]
    out_lists: List[List[int]] = [[]]

    for wid, w in enumerate(words):
        state = 0
        for ch in w:
            sym = INDEX_BY_RUNE[ch]
            nxt = next_table[state][sym]
            if nxt == -1:
                nxt = len(next_table)
                next_table[state][sym] = nxt
                next_table.append([-1] * M)
                out_lists.append([])
            state = nxt
        out_lists[state].append(wid)

    num_states = len(next_table)
    fail = [0] * num_states
    q: deque = deque()
    for sym in range(M):
        nxt = next_table[0][sym]
        if nxt == -1:
            next_table[0][sym] = 0
        else:
            fail[nxt] = 0
            q.append(nxt)

    while q:
        u = q.popleft()
        f = fail[u]
        row_u = next_table[u]
        row_f = next_table[f]
        for sym in range(M):
            v = row_u[sym]
            if v != -1:
                fv = row_f[sym]
                fail[v] = fv
                if out_lists[fv]:
                    seen_out = set(out_lists[v])
                    for wid in out_lists[fv]:
                        if wid not in seen_out:
                            out_lists[v].append(wid)
                            seen_out.add(wid)
                q.append(v)
            else:
                row_u[sym] = row_f[sym]

    ac_next_py = tuple(v for row in next_table for v in row)
    ac_out_off_list = [0]
    ac_out_words_list: List[int] = []
    for lst in out_lists:
        ac_out_words_list.extend(lst)
        ac_out_off_list.append(len(ac_out_words_list))

    ac_out_off_py = tuple(ac_out_off_list)
    ac_out_words_py = tuple(ac_out_words_list)
    word_weights_py = tuple(float(len(w)) for w in words)

    if np is not None:
        ac_next_np = np.asarray(ac_next_py, dtype=np.int32)
        ac_out_off_np = np.asarray(ac_out_off_py, dtype=np.int32)
        ac_out_words_np = np.asarray(ac_out_words_py, dtype=np.int32)
        word_weights_np = np.asarray(word_weights_py, dtype=np.float64)
    else:
        ac_next_np = None
        ac_out_off_np = None
        ac_out_words_np = None
        word_weights_np = None

    return {
        "num_words": num_words,
        "ac_next_py": ac_next_py,
        "ac_out_off_py": ac_out_off_py,
        "ac_out_words_py": ac_out_words_py,
        "word_weights_py": word_weights_py,
        "ac_next_np": ac_next_np,
        "ac_out_off_np": ac_out_off_np,
        "ac_out_words_np": ac_out_words_np,
        "word_weights_np": word_weights_np,
    }


def _ac_scan_indices(indices: Sequence[int]) -> Tuple[int, float]:
    """Scan an integer Z_29 index sequence with the cached Aho-Corasick DFA."""
    ac = _get_ac_automaton()
    num_words = ac["num_words"]
    if num_words == 0 or not indices:
        return 0, 0.0
    ac_next = ac["ac_next_py"]
    ac_out_off = ac["ac_out_off_py"]
    ac_out_words = ac["ac_out_words_py"]
    word_weights = ac["word_weights_py"]
    seen = [False] * num_words
    state = 0
    matched_chars = 0
    canon_bonus = 0.0
    for raw_idx in indices:
        state = ac_next[state * M + (raw_idx % M)]
        o0 = ac_out_off[state]
        o1 = ac_out_off[state + 1]
        if o0 < o1:
            for k in range(o0, o1):
                wid = ac_out_words[k]
                if not seen[wid]:
                    seen[wid] = True
                    wlen = word_weights[wid]
                    matched_chars += int(wlen)
                    canon_bonus += 0.15 * (wlen / 4.0)
    return matched_chars, canon_bonus


def score_ngram_raw(indices: Sequence[int]) -> float:
    """Pure statistical n-gram log-likelihood (0.25*u + 0.45*b + 0.30*t) without lexical bonus."""
    n = len(indices)
    if n == 0:
        return -999.0
    if (
        np is not None
        and n >= 16
        and RUNIC_UNIGRAM_NP is not None
        and RUNIC_BIGRAM_NP is not None
        and RUNIC_TRIGRAM_NP is not None
    ):
        arr = np.asarray(indices, dtype=np.int64) % M
        u_score = float(RUNIC_UNIGRAM_NP[arr].mean())
        b_score = float(RUNIC_BIGRAM_NP[arr[:-1], arr[1:]].mean())
        t_score = float(RUNIC_TRIGRAM_NP[arr[:-2], arr[1:-1], arr[2:]].mean())
        return 0.25 * u_score + 0.45 * b_score + 0.30 * t_score
    idx_list = indices if isinstance(indices, list) else list(indices)
    u_score = score_unigram(idx_list)
    if n < 2:
        return u_score
    b_score = score_bigram(idx_list)
    if n < 3:
        return 0.4 * u_score + 0.6 * b_score
    t_score = score_trigram(idx_list)
    return 0.25 * u_score + 0.45 * b_score + 0.30 * t_score


def score_ngram_and_bonus(indices: Sequence[int]) -> Tuple[float, float, float]:
    """Return (raw_ngram_score, lexical_bonus, combined_score) separating statistical fit from lexical bonus."""
    n = len(indices)
    if n == 0:
        return -999.0, 0.0, -999.0
    raw_ng = score_ngram_raw(indices)
    matched_chars, canon_bonus = _ac_scan_indices(indices)
    coverage_bonus = min(0.35, 0.5 * (matched_chars / max(1, n)))
    lex_bonus = min(0.85, coverage_bonus + min(0.65, canon_bonus))
    return round(raw_ng, 4), round(lex_bonus, 4), round(raw_ng + lex_bonus, 4)


def score_composite_runes(indices: List[int]) -> float:
    """
    Composite linguistic fitness score combining:
    - Unigram (0.25) + Bigram (0.45) + Trigram (0.30) log-likelihood
    - Length-normalized lexical coverage + canonical rune vocabulary bonus (capped at +0.85)
    """
    if not indices:
        return -999.0
    _, _, total = score_ngram_and_bonus(indices)
    return total


try:
    from ciphers.sprt import sprt as _sprt, bigram_llr_table as _bigram_llr_table
except ImportError:
    try:
        from sprt import sprt as _sprt, bigram_llr_table as _bigram_llr_table
    except ImportError:
        _sprt = None
        _bigram_llr_table = None


def _build_sprt_table() -> Optional[List[List[float]]]:
    if _bigram_llr_table is None:
        return None
    train_indices = []
    for pt in SOLVED_LP_PLAINTEXTS:
        runes = latin_to_rune(pt)
        train_indices.extend(INDEX_BY_RUNE[c] for c in runes if c in INDEX_BY_RUNE)
    return _bigram_llr_table(train_indices, k=0.5, n=M)


CALIBRATED_SPRT_LLR = _build_sprt_table()


# =============================================================================
# 2. Comprehensive Triage Statistics (Section 2)
# =============================================================================

def compute_unigram_ic(indices: List[int]) -> float:
    """Index of Coincidence over 29-symbol alphabet. Flat noise = 1/29 = 0.0345."""
    n = len(indices)
    if n < 2:
        return 0.0
    counts = Counter(indices)
    numerator = sum(c * (c - 1) for c in counts.values())
    return numerator / (n * (n - 1))


def compute_normalized_kappa(indices: List[int]) -> float:
    """Normalized kappa = 29 * IC. Equal to 1.0 for uniform distribution; > 1.4 for English."""
    return round(M * compute_unigram_ic(indices), 4)


def compute_bigram_ic(indices: List[int]) -> float:
    """Digraph/bigram Index of Coincidence over 29^2 pairs."""
    n = len(indices)
    if n < 3:
        return 0.0
    pairs = [indices[i] * M + indices[i + 1] for i in range(n - 1)]
    counts = Counter(pairs)
    total_pairs = len(pairs)
    numerator = sum(c * (c - 1) for c in counts.values())
    return numerator / (total_pairs * (total_pairs - 1))


def compute_conditional_entropy(indices: List[int]) -> float:
    """Conditional entropy H(X_n | X_{n-1}) in bits per symbol with Miller-Madow bias correction."""
    n = len(indices)
    if n < 2:
        return 0.0
    total_bigrams = n - 1
    unigram_counts = Counter(indices[:-1])
    bigram_counts = Counter((indices[i], indices[i + 1]) for i in range(total_bigrams))

    h_cond = 0.0
    for (prev, _curr), b_count in bigram_counts.items():
        p_prev_curr = b_count / total_bigrams
        p_curr_given_prev = b_count / unigram_counts[prev]
        h_cond -= p_prev_curr * math.log2(p_curr_given_prev)

    # Miller-Madow bias correction: +(K_xy - K_x) / (2 * N_pairs * ln 2)
    k_xy = len(bigram_counts)
    k_x = len(unigram_counts)
    mm_correction = max(0, k_xy - k_x) / (2.0 * total_bigrams * math.log(2.0))
    return round(h_cond + mm_correction, 4)


def compute_word_length_distribution(raw_text: str) -> Dict[int, int]:
    """Word length distribution preserving runic word separators ('᛫', whitespace)."""
    words = re.split(r"[᛫\s\.\:\,\;\-]+", raw_text)
    lens = Counter()
    for w in words:
        clean_len = len([c for c in w if c in INDEX_BY_RUNE])
        if clean_len > 0:
            lens[clean_len] += 1
    return dict(sorted(lens.items()))


def triage_cipher(ciphertext: str) -> dict:
    """
    Executes full statistical triage to diagnose cipher family.
    Returns IC, normalized kappa, bigram IC, conditional entropy, F-skip & doubles diagnostics, and classification.
    """
    indices = clean_runes_to_indices(ciphertext)
    n = len(indices)
    uniform_doubles = round(1.0 / 29.0, 5)

    if n < 2:
        return {
            "rune_count": n,
            "ic": 0.0,
            "normalized_kappa": 0.0,
            "bigram_ic": 0.0,
            "conditional_entropy": 0.0,
            "consecutive_doubles_count": 0,
            "consecutive_doubles_rate": 0.0,
            "uniform_doubles_rate": uniform_doubles,
            "doubles_elevation_ratio": 0.0,
            "fehu_count": len([i for i in indices if i == 0]),
            "fehu_positions": [i for i, idx in enumerate(indices) if idx == 0],
            "fehu_intervals": [],
            "mean_fehu_interval": 0.0,
            "chao_shen_entropy": 0.0,
            "double_rune_suppression_pvalue": 1.0,
            "classification": "INSUFFICIENT_DATA",
            "recommendation": "Input must contain at least 2 runes.",
        }

    ic = compute_unigram_ic(indices)
    kappa = compute_normalized_kappa(indices)
    bigram_ic = compute_bigram_ic(indices)
    cond_entropy = compute_conditional_entropy(indices)
    word_lens = compute_word_length_distribution(ciphertext)

    if analyze_f_skip_periodicity:
        f_diag = analyze_f_skip_periodicity(ciphertext)
    else:
        consec_doubles = sum(1 for i in range(n - 1) if indices[i] == indices[i + 1])
        d_rate = round(consec_doubles / (n - 1), 5)
        fehu_pos = [i for i, idx in enumerate(indices) if idx == 0]
        fehu_int = [fehu_pos[i + 1] - fehu_pos[i] for i in range(len(fehu_pos) - 1)]
        f_diag = {
            "consecutive_doubles_count": consec_doubles,
            "consecutive_doubles_rate": d_rate,
            "uniform_doubles_rate": uniform_doubles,
            "doubles_elevation_ratio": round(d_rate / uniform_doubles, 3) if uniform_doubles > 0 else 1.0,
            "fehu_count": len(fehu_pos),
            "fehu_positions": fehu_pos,
            "fehu_intervals": fehu_int,
            "mean_fehu_interval": round(sum(fehu_int) / len(fehu_int), 2) if fehu_int else 0.0,
        }

    # Classification rules calibrated against Liber Primus
    # English/solved LP: IC ~ 0.055-0.075, kappa ~ 1.6-2.2
    # Polyalphabetic periodic: IC ~ 0.040-0.052, kappa ~ 1.15-1.50
    # Flat / OTP / Running Key: IC ~ 0.033-0.039, kappa ~ 0.95-1.12
    if kappa >= 1.55:
        if bigram_ic >= 0.0035 or cond_entropy <= 3.8:
            classification = "MONOALPHABETIC_SUBSTITUTION"
            recommendation = "Test Caesar shifts, Atbash, or simple affine mappings."
        else:
            classification = "TRANSPOSITION_LAYER"
            recommendation = "Unigrams preserved but bigrams destroyed. Test columnar, rail-fence, route grids."
    elif 1.14 <= kappa < 1.55:
        classification = "PERIODIC_POLYALPHABETIC"
        recommendation = "Periodic key detected. Proceed to key length estimation (period m) & separable T-table."
    else:
        classification = "APERIODIC_OR_STREAM"
        recommendation = "Flat unigram IC. Test totient/prime mathematical streams, F-skip, or running keys."

    from ciphers.entropy import chao_shen_entropy
    from ciphers.nist_f29 import exact_double_rune_suppression_pvalue

    cs_ent = chao_shen_entropy(indices, alphabet_size=M)
    drs_p = exact_double_rune_suppression_pvalue(indices, n=M)["p_value"]
    doubles_ratio = f_diag.get("doubles_elevation_ratio", 0.0)
    return {
        "rune_count": n,
        "ic": round(ic, 5),
        "normalized_kappa": round(kappa, 4),
        "bigram_ic": round(bigram_ic, 5),
        "conditional_entropy": cond_entropy,
        "chao_shen_entropy": cs_ent,
        "double_rune_suppression_pvalue": drs_p,
        "word_lengths": word_lens,
        "consecutive_doubles_count": f_diag.get("consecutive_doubles_count", 0),
        "consecutive_doubles_rate": f_diag.get("consecutive_doubles_rate", 0.0),
        "uniform_doubles_rate": f_diag.get("uniform_doubles_rate", uniform_doubles),
        "doubles_elevation_ratio": doubles_ratio,
        "doublet_suppressed": bool(doubles_ratio < 0.45 and 0 in indices and n >= 40),
        "fehu_count": f_diag.get("fehu_count", 0),
        "fehu_positions": f_diag.get("fehu_positions", []),
        "fehu_intervals": f_diag.get("fehu_intervals", []),
        "mean_fehu_interval": f_diag.get("mean_fehu_interval", 0.0),
        "classification": classification,
        "recommendation": recommendation,
    }


# =============================================================================
# 3. Multi-Metric Key Length Estimation (Section 3)
# =============================================================================

def kasiski_weighted_gcd(
    indices: List[int],
    min_ngram: int = 3,
    max_period: int = 32,
    lag_spectrum: Optional[Dict[int, int]] = None,
) -> Dict[int, float]:
    """
    Weighted GCD voting on distances between identical runic n-grams (n >= 3).
    Longer repeats receive exponentially higher confidence weight.
    Optionally consumes lag_coincidence_spectrum to incorporate elevated unigram repeat peaks.
    """
    n = len(indices)
    if n < min_ngram * 2:
        return {}

    # Find repeats
    ngram_positions: Dict[Tuple[int, ...], List[int]] = {}
    for length in range(min_ngram, min(min_ngram + 3, n // 2)):
        for i in range(n - length + 1):
            gram = tuple(indices[i:i + length])
            ngram_positions.setdefault(gram, []).append(i)

    votes = {p: 0.0 for p in range(1, max_period + 1)}
    for gram, positions in ngram_positions.items():
        if len(positions) < 2:
            continue
        g_len = len(gram)
        weight = float(g_len ** 2)
        for i in range(len(positions)):
            for j in range(i + 1, len(positions)):
                dist = positions[j] - positions[i]
                if dist <= 0:
                    continue
                for p in range(1, max_period + 1):
                    if dist % p == 0:
                        votes[p] += weight / math.sqrt(p)

    # Incorporate coincidence peaks from lag_spectrum if provided
    if lag_spectrum:
        for lag, count in lag_spectrum.items():
            if lag > max_period * 2:
                continue
            excess = count - (n - lag) / float(M)
            if excess > math.sqrt(max(1.0, n / float(M))):
                for p in range(1, max_period + 1):
                    if lag % p == 0:
                        votes[p] += (excess / math.sqrt(p)) * 0.5

    max_v = max(votes.values()) if votes and max(votes.values()) > 0 else 1.0
    return {p: round(v / max_v, 4) for p, v in votes.items()}


def lag_coincidence_spectrum(indices: List[int], max_lag: int = 32) -> Dict[int, int]:
    """
    Computes the shared lag-coincidence spectrum kappa(d) = sum [c_i == c_{i+d}].
    Evaluated once and consumed across Kasiski repeats, difference periodogram, and column-IoC.
    """
    n = len(indices)
    spectrum = {}
    limit = min(max_lag, n - 1)
    for d in range(1, limit + 1):
        spectrum[d] = sum(1 for i in range(n - d) if indices[i] == indices[i + d])
    return spectrum


def difference_periodogram(
    indices: List[int],
    max_lag: int = 32,
    lag_spectrum: Optional[Dict[int, int]] = None,
) -> Dict[int, float]:
    """
    Key-cancelling comb filter: D_i = (c_i - c_{i+tau}) mod 29.
    For an m-periodic key, the key cancels completely at tau = k*m.
    Evaluates chi-squared divergence from uniform across all 29 bins.
    Consumes pre-computed lag_coincidence_spectrum for bin 0.
    """
    n = len(indices)
    out = {}
    for tau in range(1, min(max_lag + 1, n // 2)):
        n_pairs = n - tau
        if n_pairs <= 0:
            continue
        expected = n_pairs / float(M)
        diffs = [(indices[i] - indices[i + tau]) % M for i in range(n_pairs)]
        counts = Counter(diffs)
        # Use pre-computed lag_coincidence_spectrum for bin 0 when available
        if lag_spectrum is not None and tau in lag_spectrum:
            counts[0] = lag_spectrum[tau]

        chi2 = sum(((counts.get(b, 0) - expected) ** 2) / expected for b in range(M))
        out[tau] = round(chi2, 3)
    return out


def column_ioc_scan(
    indices: List[int],
    max_period: int = 32,
    lag_spectrum: Optional[Dict[int, int]] = None,
) -> Dict[int, float]:
    """
    Average column Index of Coincidence across periods m = 1..max_period.
    When lag_spectrum is provided, computes column coincidences directly in O(n/m) time.
    """
    scores = {}
    n = len(indices)
    for m in range(1, min(max_period + 1, n // 2)):
        if lag_spectrum is not None:
            max_k = (n - 1) // m
            tot_coincidences = sum(
                lag_spectrum.get(k * m, sum(1 for i in range(n - k * m) if indices[i] == indices[i + k * m]))
                for k in range(1, max_k + 1)
            )
            col_lens = [(n - 1 - j) // m + 1 for j in range(m)]
            tot_pairs = sum(l * (l - 1) // 2 for l in col_lens)
            avg_ioc = (tot_coincidences / tot_pairs) if tot_pairs > 0 else 0.0
        else:
            cols = [indices[i::m] for i in range(m)]
            col_iocs = [compute_unigram_ic(col) for col in cols if len(col) > 1]
            avg_ioc = sum(col_iocs) / len(col_iocs) if col_iocs else 0.0
        scores[m] = round(avg_ioc, 5)
    return scores


def _f_skip_segment_ioc_scan(indices: List[int], max_period: int) -> Dict[int, float]:
    """Compute weighted column IoC across Fehu-free segments for F-skip period detection."""
    segs = _longest_fehu_free_segments(indices, min_len=6)
    if not segs:
        return {}
    out: Dict[int, float] = {}
    for m in range(1, max_period + 1):
        tot_coinc = 0
        tot_pairs = 0
        for s0, s1 in segs:
            seg = indices[s0:s1]
            if len(seg) < m * 2:
                continue
            for col in range(m):
                c_slice = seg[col::m]
                L = len(c_slice)
                if L > 1:
                    cnt = Counter(c_slice)
                    tot_coinc += sum(v * (v - 1) for v in cnt.values())
                    tot_pairs += L * (L - 1)
        out[m] = round((tot_coinc / tot_pairs) if tot_pairs > 0 else 0.0, 5)
    return out


def consensus_key_length_estimation(ciphertext: str, max_period: int = 30) -> List[Tuple[int, float, dict]]:
    """
    Combines Kasiski weighted GCD voting, Difference Periodogram comb filter,
    Column-IoC scans, and F-skip segment IoC with an MDL / BIC penalty (m * log2(29)) to rank candidate periods.
    Leverages a shared pre-computed lag coincidence spectrum.
    """
    indices = clean_runes_to_indices(ciphertext)
    n = len(indices)
    if n < 4:
        return [(1, 1.0, {"kasiski": 0, "diff_chi2": 0, "col_ioc": 0, "f_skip_segment_ioc": 0})]

    max_p = min(max_period, 24, max(6, n // 10)) if n >= 12 else min(max_period, 4)
    spectrum = lag_coincidence_spectrum(indices, max_lag=max_p * 2)
    kas = kasiski_weighted_gcd(indices, max_period=max_p, lag_spectrum=spectrum)
    diff = difference_periodogram(indices, max_lag=max_p, lag_spectrum=spectrum)
    col = column_ioc_scan(indices, max_period=max_p, lag_spectrum=spectrum)
    has_fehu = 0 in indices and n >= 24
    fs_ioc = _f_skip_segment_ioc_scan(indices, max_p) if has_fehu else {}

    diff_max = max(diff.values()) if diff and max(diff.values()) > 0 else 1.0
    col_max = max(col.values()) if col and max(col.values()) > 0 else 0.0345
    fs_max = max(fs_ioc.values()) if fs_ioc and max(fs_ioc.values()) > 0 else 0.0345

    ranked = []
    for m in range(1, max_p + 1):
        k_val = kas.get(m, 0.0)
        d_val = diff.get(m, 0.0) / diff_max
        c_val = col.get(m, 0.0345) / col_max
        fs_val = (fs_ioc.get(m, 0.0345) / fs_max) if fs_ioc else 0.0

        # Model complexity penalty (BIC): m * log2(29) / total_runes
        bic_penalty = (m * 4.86) / max(10, n)
        if fs_ioc:
            composite_score = (0.30 * k_val + 0.30 * d_val + 0.25 * c_val + 0.15 * fs_val) - (bic_penalty * 0.15)
        else:
            composite_score = (0.35 * k_val + 0.35 * d_val + 0.30 * c_val) - (bic_penalty * 0.15)

        meta = {
            "kasiski_score": round(k_val, 3),
            "diff_chi2": diff.get(m, 0.0),
            "col_ioc": col.get(m, 0.0),
            "f_skip_segment_ioc": fs_ioc.get(m, 0.0),
            "composite": round(composite_score, 4),
        }
        ranked.append((m, round(composite_score, 4), meta))

    return sorted(ranked, key=lambda x: -x[1])


# =============================================================================
# 4. Separable Per-Column Solver & T-Table (Section 4 & 5)
# =============================================================================

def compute_t_table(indices: List[int], period: int) -> List[List[float]]:
    """
    Computes T[i][s] = log-likelihood of column i decoded with shift s (0..28).
    Dimensions: period x 29.
    Independent coordinate-wise decomposition: O(29 * m).
    """
    t_table = []
    for col_idx in range(period):
        column = indices[col_idx::period]
        col_scores = []
        for s in range(M):
            # p_val = (c - s) % 29
            score = sum(RUNIC_UNIGRAM_LOGP[(c - s) % M] for c in column)
            col_scores.append(round(score, 4))
        t_table.append(col_scores)
    return t_table


def solve_separable_key(t_table: List[List[float]]) -> List[int]:
    """Free optimal separable key: k_i* = argmax_s T[i][s]."""
    return [row.index(max(row)) for row in t_table]


def align_columns_mic(indices: List[int], period: int) -> Tuple[List[int], int]:
    """
    Mutual Index of Coincidence (MIC) alignment across columns to find relative shifts,
    followed by a 29-way scan over the gauge shift constant g to find optimal absolute key.
    """
    if period <= 1:
        return [0], 0

    cols = [indices[i::period] for i in range(period)]
    col_counts = [Counter(c) for c in cols]

    relative_shifts = [0] * period
    # Column 0 is the anchor (shift = 0)
    for col_i in range(1, period):
        best_s, best_mic = 0, -1.0
        n0 = len(cols[0])
        ni = len(cols[col_i])
        if n0 < 1 or ni < 1:
            continue
        for s in range(M):
            mic = sum(
                col_counts[0].get(r, 0) * col_counts[col_i].get((r + s) % M, 0)
                for r in range(M)
            ) / (n0 * ni)
            if mic > best_mic:
                best_mic = mic
                best_s = s
        relative_shifts[col_i] = best_s

    # Resolve global gauge constant g in 0..28
    best_g, best_score = 0, -999.0
    for g in range(M):
        candidate_key = [(rel + g) % M for rel in relative_shifts]
        dec_indices = [(indices[i] - candidate_key[i % period]) % M for i in range(len(indices))]
        score = score_unigram(dec_indices)
        if score > best_score:
            best_score = score
            best_g = g

    final_key = [(rel + best_g) % M for rel in relative_shifts]
    return final_key, best_g


def hill_climbing_coupled(
    indices: List[int],
    period: int,
    start_key: Optional[List[int]] = None,
    restarts: int = 3,
    steps_per_restart: int = 120,
    seed: int = 3301,
) -> Tuple[List[int], float]:
    """
    Coupled hill climbing with random restarts and bigram/composite scoring.
    Escapes local optima of separable unigram solutions.
    Accelerated with native_score_z29_batch when available.
    """
    n = len(indices)
    if n < 2:
        return [0] * period, -999.0

    rng = random.Random(seed)
    use_native_batch = (
        np is not None
        and native_score_z29_batch is not None
        and is_native_available()
        and n >= 8
    )
    idx_np = np.asarray(indices, dtype=np.int64) % M if np is not None else None
    pos_mod = (np.arange(n, dtype=np.int64) % period) if np is not None else None

    global_best_key = list(start_key) if start_key else [0] * period
    best_dec = [(indices[i] - global_best_key[i % period]) % M for i in range(n)]
    global_best_score = score_composite_runes(best_dec)

    for r in range(restarts):
        if r == 0 and start_key is not None:
            current_key = list(start_key)
        else:
            current_key = [rng.randint(0, M - 1) for _ in range(period)]

        cur_dec = [(indices[i] - current_key[i % period]) % M for i in range(n)]
        current_score = score_composite_runes(cur_dec)

        improved = True
        step = 0
        while improved and step < steps_per_restart:
            improved = False
            step += 1
            col = step % period
            original_val = current_key[col]

            best_delta_val = original_val
            best_delta_score = current_score

            if use_native_batch and idx_np is not None and pos_mod is not None:
                cand_vals = [v for v in range(M) if v != original_val]
                k_mat = np.tile(np.asarray(current_key, dtype=np.int64), (len(cand_vals), 1))
                k_mat[:, col] = cand_vals
                dec_mat = np.ascontiguousarray((idx_np[None, :] - k_mat[:, pos_mod]) % M, dtype=np.uint8)
                batch_scores = native_score_z29_batch(
                    dec_mat, n, len(cand_vals), _UNIGRAM_FLAT, _BIGRAM_FLAT
                )
                if batch_scores:
                    best_i = max(range(len(batch_scores)), key=lambda i: batch_scores[i])
                    best_cand_val = cand_vals[best_i]
                    test_score = score_composite_runes(dec_mat[best_i].tolist())
                    if test_score > best_delta_score:
                        best_delta_score = test_score
                        best_delta_val = best_cand_val
            else:
                for cand_val in range(M):
                    if cand_val == original_val:
                        continue
                    current_key[col] = cand_val
                    test_dec = [(indices[i] - current_key[i % period]) % M for i in range(n)]
                    test_score = score_composite_runes(test_dec)
                    if test_score > best_delta_score:
                        best_delta_score = test_score
                        best_delta_val = cand_val

            if best_delta_score > current_score + 0.005:
                current_key[col] = best_delta_val
                current_score = best_delta_score
                improved = True
            else:
                current_key[col] = original_val

        if current_score > global_best_score:
            global_best_score = current_score
            global_best_key = list(current_key)

    return global_best_key, round(global_best_score, 4)


def solve_periodic_bigram_exact(
    indices: List[int],
    m: int,
    logP2: Optional[List[List[float]]] = None,
    include_unigrams: bool = True,
) -> Tuple[List[int], float]:
    """
    Exact periodic-key recovery under the calibrated bigram (+ unigram) model.
    Formulates periodic key search as a pairwise Markov Random Field on a cycle of length m
    and finds the global Maximum A Posteriori (MAP) key in deterministic O(29^3 * m) time
    using conditioned Viterbi dynamic programming.

    Guarantees finding the globally optimal key under the model with zero restarts
    and zero susceptibility to local hill-climbing optima.
    """
    n = len(indices)
    if n < 2 or m <= 0:
        return [0] * max(1, m), -999.0

    L2 = logP2 if logP2 is not None else RUNIC_BIGRAM_LOGP
    L1 = RUNIC_UNIGRAM_LOGP

    if m == 1:
        best_k0 = 0
        best_score = -999.0
        for x in range(M):
            score = sum(L2[(indices[i] - x) % M][(indices[i + 1] - x) % M] for i in range(n - 1)) / (n - 1)
            if include_unigrams:
                score_u = sum(L1[(indices[i] - x) % M] for i in range(n)) / n
                score = 0.6 * score + 0.4 * score_u
            if score > best_score:
                best_score = score
                best_k0 = x
        return [best_k0], round(best_score, 4)

    # 1. Collect ciphertext pair counts for each column transition j -> (j+1)%m
    col_pairs: List[Counter] = [Counter() for _ in range(m)]
    col_unigrams: List[Counter] = [Counter() for _ in range(m)]

    for i in range(n):
        col_unigrams[i % m][indices[i]] += 1
        if i < n - 1:
            col_pairs[i % m][(indices[i], indices[i + 1])] += 1

    # Weights
    w_b = 0.6 / max(1, n - 1)
    w_u = 0.4 / max(1, n) if include_unigrams else 0.0

    # 2. Build pairwise potential tables S_j[x][y] for each transition j in 0..m-1
    if np is not None:
        L2_np = np.asarray(L2, dtype=np.float64)
        L1_np = np.asarray(L1, dtype=np.float64)
        ar29 = np.arange(M, dtype=np.int64)
        S_np = np.zeros((m, M, M), dtype=np.float64)

        for j in range(m):
            if include_unigrams and col_unigrams[j]:
                u_vals = np.array(list(col_unigrams[j].keys()), dtype=np.int64)
                u_cnts = np.array(list(col_unigrams[j].values()), dtype=np.float64)
                p_u = (u_vals[:, None] - ar29[None, :]) % M
                u_vec = (u_cnts[:, None] * L1_np[p_u]).sum(axis=0) * w_u
                S_np[j] += u_vec[:, None]

            if col_pairs[j]:
                p_keys = list(col_pairs[j].keys())
                c1 = np.array([k[0] for k in p_keys], dtype=np.int64)
                c2 = np.array([k[1] for k in p_keys], dtype=np.int64)
                b_cnts = np.array(list(col_pairs[j].values()), dtype=np.float64)
                p1 = (c1[:, None] - ar29[None, :]) % M
                p2 = (c2[:, None] - ar29[None, :]) % M
                S_np[j] += w_b * (L2_np[p1[:, :, None], p2[:, None, :]] * b_cnts[:, None, None]).sum(axis=0)

        if m == 2:
            tot = S_np[0] + S_np[1].T
            flat_idx = int(np.argmax(tot))
            x, y = divmod(flat_idx, M)
            return [int(x), int(y)], round(float(tot[x, y]), 4)

        dp = S_np[0].copy()  # shape (29, 29): dp[a, y]
        backtrack = np.zeros((m, M, M), dtype=np.int64)
        for j in range(1, m - 1):
            cand = dp[:, :, None] + S_np[j][None, :, :]  # (a, y, z)
            best_prev = np.argmax(cand, axis=1)           # (a, z)
            dp = np.take_along_axis(cand, best_prev[:, None, :], axis=1)[:, 0, :]
            backtrack[j] = best_prev

        closure = dp + S_np[m - 1].T  # closure[a, w] = dp[a, w] + S[m-1][w, a]
        best_last_per_a = np.argmax(closure, axis=1)
        scores_per_a = closure[ar29, best_last_per_a]
        best_a = int(np.argmax(scores_per_a))
        global_best_score = float(scores_per_a[best_a])
        path = [0] * m
        path[0] = best_a
        curr = int(best_last_per_a[best_a])
        path[m - 1] = curr
        for j in range(m - 2, 0, -1):
            curr = int(backtrack[j, best_a, curr])
            path[j] = curr
        return path, round(global_best_score, 4)

    S: List[List[List[float]]] = [[[0.0] * M for _ in range(M)] for _ in range(m)]
    for j in range(m):
        pairs_j = list(col_pairs[j].items())
        u_counts_j = list(col_unigrams[j].items()) if include_unigrams else []

        for x in range(M):
            u_contrib = 0.0
            if include_unigrams:
                for c_val, count in u_counts_j:
                    u_contrib += count * L1[(c_val - x) % M]

            for y in range(M):
                b_contrib = 0.0
                for (c1, c2), count in pairs_j:
                    b_contrib += count * L2[(c1 - x) % M][(c2 - y) % M]

                S[j][x][y] = (w_b * b_contrib) + (w_u * u_contrib)

    # 3. Solve pairwise MRF on cycle of length m via 29-way conditioned Viterbi
    if m == 2:
        best_k = [0, 0]
        best_score = -999.0
        for x in range(M):
            for y in range(M):
                score = S[0][x][y] + S[1][y][x]
                if score > best_score:
                    best_score = score
                    best_k = [x, y]
        return best_k, round(best_score, 4)

    global_best_score = -1e9
    global_best_path = [0] * m

    for a in range(M):
        # Forward pass conditioned on k_0 = a
        dp = [S[0][a][y] for y in range(M)]
        backtrack = [[0] * M for _ in range(m)]

        for j in range(1, m - 1):
            next_dp = [-1e9] * M
            S_j = S[j]
            for z in range(M):
                best_val = -1e9
                best_prev = 0
                for y in range(M):
                    cand = dp[y] + S_j[y][z]
                    if cand > best_val:
                        best_val = cand
                        best_prev = y
                next_dp[z] = best_val
                backtrack[j][z] = best_prev
            dp = next_dp

        # Close the cycle at node m-1 -> node 0 (which is fixed to a)
        best_closure = -1e9
        best_last = 0
        S_last = S[m - 1]
        for w in range(M):
            cand = dp[w] + S_last[w][a]
            if cand > best_closure:
                best_closure = cand
                best_last = w

        if best_closure > global_best_score:
            global_best_score = best_closure
            path = [0] * m
            path[0] = a
            path[m - 1] = best_last
            curr = best_last
            for j in range(m - 2, 0, -1):
                curr = backtrack[j][curr]
                path[j] = curr
            global_best_path = path

    return global_best_path, round(global_best_score, 4)


def solve_interrupter_bigram_exact(
    indices: List[int],
    m: int,
    config: Optional[InterrupterConfig] = None,
    logP2: Optional[List[List[float]]] = None,
    include_unigrams: bool = True,
) -> Tuple[List[int], float]:
    """
    Exact key recovery under the calibrated bigram (+ unigram) model for dynamic interrupter modes.
    Derives deterministic pointer sequences and cumulative offsets from InterrupterConfig,
    groups pair terms by key pointer pairs, asserts chain/cycle graph structure,
    and solves via conditioned Viterbi on the MRF.
    Falls back to hill climbing if the interrupter mode yields a non-decomposable graph structure.
    """
    if config is None:
        return solve_periodic_bigram_exact(indices, m, logP2, include_unigrams)

    n = len(indices)
    if n < 2 or m <= 0:
        return [0] * max(1, m), -999.0

    L2 = logP2 if logP2 is not None else RUNIC_BIGRAM_LOGP
    L1 = RUNIC_UNIGRAM_LOGP

    # 1. Derive deterministic pointer sequence and cumulative offsets from ciphertext
    key_ptr = 0
    cumulative_offset = 0
    pointers: List[int] = []
    offsets: List[int] = []
    is_passthrough: List[bool] = []

    for pos, c_val in enumerate(indices):
        is_interrupt = (
            pos in config.interrupt_positions or
            c_val in config.interrupt_indices
        )
        if is_interrupt and config.pass_through:
            is_passthrough.append(True)
            pointers.append(0)
            offsets.append(0)
        else:
            is_passthrough.append(False)
            pointers.append(key_ptr % m)
            offsets.append(cumulative_offset % M)

        if is_interrupt:
            if config.reset_on_interrupt:
                key_ptr = 0
            elif not config.pause_on_interrupt:
                key_ptr += 1
            if config.offset_step != 0:
                cumulative_offset = (cumulative_offset + config.offset_step) % M
        else:
            key_ptr += 1

    # Check graph structure of active pointer transitions
    transitions = set()
    for i in range(n - 1):
        if not is_passthrough[i] and not is_passthrough[i + 1]:
            u = pointers[i]
            v = pointers[i + 1]
            if u != v:
                transitions.add((u, v))

    # Permitted transitions for chain/cycle Viterbi: forward j -> (j+1)%m, or reset j -> 0
    non_standard = False
    for u, v in transitions:
        if v != (u + 1) % m and v != 0:
            non_standard = True
            break

    if non_standard:
        # Non-chain/cycle graph structure: fallback to coupled hill climbing
        return hill_climbing_coupled(indices, m, restarts=3)

    # 2. Build pairwise and unary potentials
    w_b = 0.6 / max(1, n - 1)
    w_u = 0.4 / max(1, n) if include_unigrams else 0.0

    if np is not None:
        L2_np = np.asarray(L2, dtype=np.float64)
        L1_np = np.asarray(L1, dtype=np.float64)
        ar29 = np.arange(M, dtype=np.int64)
        V_np = np.zeros((m, M), dtype=np.float64)
        S_fwd_np = np.zeros((m, M, M), dtype=np.float64)
        S_reset_np = np.zeros((m, M, M), dtype=np.float64)

        if include_unigrams:
            u_groups: Dict[Tuple[int, int, int], int] = {}
            for i in range(n):
                if not is_passthrough[i]:
                    k_u = (pointers[i], offsets[i], indices[i] % M)
                    u_groups[k_u] = u_groups.get(k_u, 0) + 1
            for (col, off, c_val), cnt in u_groups.items():
                V_np[col] += (w_u * cnt) * L1_np[(c_val - ar29 - off) % M]

        pt1_groups: Dict[Tuple[int, int, int, int], int] = {}
        pt2_groups: Dict[Tuple[int, int, int, int], int] = {}
        self_groups: Dict[Tuple[int, int, int, int, int], int] = {}
        fwd_groups: Dict[int, Dict[Tuple[int, int, int, int], int]] = {}
        rst_groups: Dict[int, Dict[Tuple[int, int, int, int], int]] = {}

        for i in range(n - 1):
            pt1_pass = is_passthrough[i]
            pt2_pass = is_passthrough[i + 1]
            c1, c2 = indices[i] % M, indices[i + 1] % M
            off1, off2 = offsets[i], offsets[i + 1]
            if pt1_pass and pt2_pass:
                continue
            elif pt1_pass:
                k_p1 = (pointers[i + 1], c1, c2, off2)
                pt1_groups[k_p1] = pt1_groups.get(k_p1, 0) + 1
            elif pt2_pass:
                k_p2 = (pointers[i], c1, c2, off1)
                pt2_groups[k_p2] = pt2_groups.get(k_p2, 0) + 1
            else:
                u, v = pointers[i], pointers[i + 1]
                if u == v:
                    k_s = (u, c1, c2, off1, off2)
                    self_groups[k_s] = self_groups.get(k_s, 0) + 1
                elif v == (u + 1) % m:
                    d_u = fwd_groups.setdefault(u, {})
                    k_f = (c1, c2, off1, off2)
                    d_u[k_f] = d_u.get(k_f, 0) + 1
                elif v == 0:
                    d_u = rst_groups.setdefault(u, {})
                    k_r = (c1, c2, off1, off2)
                    d_u[k_r] = d_u.get(k_r, 0) + 1

        for (v, c1, c2, off2), cnt in pt1_groups.items():
            V_np[v] += (w_b * cnt) * L2_np[c1, (c2 - ar29 - off2) % M]
        for (u, c1, c2, off1), cnt in pt2_groups.items():
            V_np[u] += (w_b * cnt) * L2_np[(c1 - ar29 - off1) % M, c2]
        for (u, c1, c2, off1, off2), cnt in self_groups.items():
            V_np[u] += (w_b * cnt) * L2_np[(c1 - ar29 - off1) % M, (c2 - ar29 - off2) % M]

        for u, grp in fwd_groups.items():
            items = list(grp.items())
            c1_a = np.array([it[0][0] for it in items], dtype=np.int64)[:, None]
            c2_a = np.array([it[0][1] for it in items], dtype=np.int64)[:, None]
            o1_a = np.array([it[0][2] for it in items], dtype=np.int64)[:, None]
            o2_a = np.array([it[0][3] for it in items], dtype=np.int64)[:, None]
            cnt_a = np.array([it[1] for it in items], dtype=np.float64)[:, None, None]
            p1 = (c1_a - ar29[None, :] - o1_a) % M
            p2 = (c2_a - ar29[None, :] - o2_a) % M
            S_fwd_np[u] += w_b * (L2_np[p1[:, :, None], p2[:, None, :]] * cnt_a).sum(axis=0)

        for u, grp in rst_groups.items():
            items = list(grp.items())
            c1_a = np.array([it[0][0] for it in items], dtype=np.int64)[:, None]
            c2_a = np.array([it[0][1] for it in items], dtype=np.int64)[:, None]
            o1_a = np.array([it[0][2] for it in items], dtype=np.int64)[:, None]
            o2_a = np.array([it[0][3] for it in items], dtype=np.int64)[:, None]
            cnt_a = np.array([it[1] for it in items], dtype=np.float64)[:, None, None]
            p1 = (c1_a - ar29[None, :] - o1_a) % M
            p2 = (c2_a - ar29[None, :] - o2_a) % M
            S_reset_np[u] += w_b * (L2_np[p1[:, :, None], p2[:, None, :]] * cnt_a).sum(axis=0)

        if m == 1:
            tot = V_np[0] + np.diag(S_fwd_np[0])
            best_k0 = int(np.argmax(tot))
            return [best_k0], round(float(tot[best_k0]), 4)

        if m == 2:
            tot = V_np[0][:, None] + V_np[1][None, :] + S_fwd_np[0] + S_fwd_np[1].T + S_reset_np[1].T
            flat_idx = int(np.argmax(tot))
            x, y = divmod(flat_idx, M)
            return [int(x), int(y)], round(float(tot[x, y]), 4)

        dp = V_np[0][:, None] + S_fwd_np[0] + V_np[1][None, :] + S_reset_np[1].T  # (a, y)
        backtrack = np.zeros((m, M, M), dtype=np.int64)
        for j in range(1, m - 1):
            nxt_col = (j + 1) % m
            bonus = V_np[nxt_col][None, :] + (S_reset_np[nxt_col].T if (j + 1) < m - 1 else 0.0)
            cand = dp[:, :, None] + S_fwd_np[j][None, :, :] + bonus[:, None, :]
            best_prev = np.argmax(cand, axis=1)
            dp = np.take_along_axis(cand, best_prev[:, None, :], axis=1)[:, 0, :]
            backtrack[j] = best_prev
        closure = dp + S_fwd_np[m - 1].T + S_reset_np[m - 1].T
        best_last_per_a = np.argmax(closure, axis=1)
        scores_per_a = closure[ar29, best_last_per_a]
        best_a = int(np.argmax(scores_per_a))
        global_best_score = float(scores_per_a[best_a])
        path = [0] * m
        path[0] = best_a
        curr = int(best_last_per_a[best_a])
        path[m - 1] = curr
        for j in range(m - 2, 0, -1):
            curr = int(backtrack[j, best_a, curr])
            path[j] = curr
        return path, round(global_best_score, 4)

    V = [[0.0] * M for _ in range(m)]
    if include_unigrams:
        for i in range(n):
            if not is_passthrough[i]:
                col = pointers[i]
                off = offsets[i]
                c_val = indices[i]
                for x in range(M):
                    V[col][x] += w_u * L1[(c_val - x - off) % M]

    S_fwd = [[[0.0] * M for _ in range(M)] for _ in range(m)]
    S_reset = [[[0.0] * M for _ in range(M)] for _ in range(m)]

    for i in range(n - 1):
        pt1_pass = is_passthrough[i]
        pt2_pass = is_passthrough[i + 1]
        c1, c2 = indices[i], indices[i + 1]
        off1, off2 = offsets[i], offsets[i + 1]

        if pt1_pass and pt2_pass:
            continue
        elif pt1_pass:
            v = pointers[i + 1]
            for y in range(M):
                p2 = (c2 - y - off2) % M
                V[v][y] += w_b * L2[c1 % M][p2]
        elif pt2_pass:
            u = pointers[i]
            for x in range(M):
                p1 = (c1 - x - off1) % M
                V[u][x] += w_b * L2[p1][c2 % M]
        else:
            u = pointers[i]
            v = pointers[i + 1]
            if u == v:
                # Self-loop
                for x in range(M):
                    p1 = (c1 - x - off1) % M
                    p2 = (c2 - x - off2) % M
                    V[u][x] += w_b * L2[p1][p2]
            elif v == (u + 1) % m:
                # Forward transition
                for x in range(M):
                    p1 = (c1 - x - off1) % M
                    for y in range(M):
                        p2 = (c2 - y - off2) % M
                        S_fwd[u][x][y] += w_b * L2[p1][p2]
            elif v == 0:
                # Reset transition to column 0
                for x in range(M):
                    p1 = (c1 - x - off1) % M
                    for a in range(M):
                        p2 = (c2 - a - off2) % M
                        S_reset[u][x][a] += w_b * L2[p1][p2]

    # 3. 29-way conditioned Viterbi over k_0 = a
    if m == 1:
        best_k0 = 0
        best_score = -1e9
        for x in range(M):
            score = V[0][x] + S_fwd[0][x][x]
            if score > best_score:
                best_score = score
                best_k0 = x
        return [best_k0], round(best_score, 4)

    if m == 2:
        best_k = [0, 0]
        best_score = -1e9
        for x in range(M):
            for y in range(M):
                score = V[0][x] + V[1][y] + S_fwd[0][x][y] + S_fwd[1][y][x] + S_reset[1][y][x]
                if score > best_score:
                    best_score = score
                    best_k = [x, y]
        return best_k, round(best_score, 4)

    global_best_score = -1e9
    global_best_path = [0] * m

    for a in range(M):
        dp = [V[0][a] + S_fwd[0][a][y] + V[1][y] + S_reset[1][y][a] for y in range(M)]
        backtrack = [[0] * M for _ in range(m)]

        for j in range(1, m - 1):
            next_dp = [-1e9] * M
            S_j = S_fwd[j]
            V_next = V[(j + 1) % m]
            R_next = S_reset[(j + 1) % m]
            for z in range(M):
                best_val = -1e9
                best_prev = 0
                bonus = V_next[z] + (R_next[z][a] if (j + 1) < m - 1 else 0.0)
                for y in range(M):
                    cand = dp[y] + S_j[y][z] + bonus
                    if cand > best_val:
                        best_val = cand
                        best_prev = y
                next_dp[z] = best_val
                backtrack[j][z] = best_prev
            dp = next_dp

        best_closure = -1e9
        best_last = 0
        S_last = S_fwd[m - 1]
        R_last = S_reset[m - 1]
        for w in range(M):
            cand = dp[w] + S_last[w][a] + R_last[w][a]
            if cand > best_closure:
                best_closure = cand
                best_last = w

        if best_closure > global_best_score:
            global_best_score = best_closure
            path = [0] * m
            path[0] = a
            path[m - 1] = best_last
            curr = best_last
            for j in range(m - 2, 0, -1):
                curr = backtrack[j][curr]
                path[j] = curr
            global_best_path = path

    return global_best_path, round(global_best_score, 4)


# =============================================================================
# 5. Fast Dictionary Screening with T-Table Trick (Section 5)
# =============================================================================

def score_dictionary_keys_t_table(
    t_table: List[List[float]],
    candidate_keys: List[Any],
) -> List[Tuple[Any, float]]:
    """
    Evaluates candidate word keys in O(m) operations per candidate using the T-table trick:
    Score(k) = sum_{i=0}^{m-1} T[i][k_i].
    Supports both raw shift lists (List[int]) and rich key variant dictionaries.
    """
    m = len(t_table)
    if m == 0 or len(candidate_keys) == 0:
        return []
    if np is not None and len(candidate_keys) >= 64:
        tbl_np = np.asarray(t_table, dtype=np.float64)
        ar_m = np.arange(m, dtype=np.int64)
        valid_keys: Any = None
        mat: Any = None
        if isinstance(candidate_keys, np.ndarray) and candidate_keys.ndim == 2:
            k_len = candidate_keys.shape[1]
            if k_len == 0:
                return []
            valid_keys = candidate_keys
            arr = np.asarray(candidate_keys, dtype=np.int64) % M
            mat = arr if k_len == m else arr[:, ar_m % k_len]
        elif not isinstance(candidate_keys[0], dict):
            k0_len = len(candidate_keys[0])
            if k0_len > 0 and all(not isinstance(k, dict) and len(k) == k0_len for k in candidate_keys):
                valid_keys = candidate_keys
                arr = np.asarray(candidate_keys, dtype=np.int64) % M
                mat = arr if k0_len == m else arr[:, ar_m % k0_len]

        if mat is None:
            valid_keys_list: List[Any] = []
            mat_rows: List[List[int]] = []
            for key in candidate_keys:
                shifts = key["shifts"] if isinstance(key, dict) else key
                k_len = len(shifts)
                if k_len == 0:
                    continue
                valid_keys_list.append(key)
                mat_rows.append([shifts[i % k_len] % M for i in range(m)])
            if not valid_keys_list:
                return []
            valid_keys = valid_keys_list
            mat = np.asarray(mat_rows, dtype=np.int64)

        means = tbl_np[ar_m[None, :], mat].mean(axis=1)
        order = np.argsort(-means)
        return [(valid_keys[int(idx)], round(float(means[int(idx)]), 4)) for idx in order]

    scored = []
    for key in candidate_keys:
        shifts = key["shifts"] if isinstance(key, dict) else key
        k_len = len(shifts)
        if k_len == 0:
            continue
        # Tile or slice key to match period m
        key_shifts = [shifts[i % k_len] for i in range(m)]
        total = sum(t_table[i][key_shifts[i]] for i in range(m))
        scored.append((key, round(total / m, 4)))
    return sorted(scored, key=lambda x: -x[1])


_MASTER_KEY_VARIANTS_CACHE: Optional[List[Any]] = None
_MASTER_KEY_VARIANTS_ROTATED_CACHE: Optional[List[Any]] = None
_MASTER_KEY_BUCKETS_CACHE: Optional[Dict[int, Dict[str, Any]]] = None


def _get_master_key_variants(include_rotations: bool = False) -> List[Any]:
    """Retrieve and cache all key shift variants across the master dictionary, optionally including cyclic phase rotations."""
    global _MASTER_KEY_VARIANTS_CACHE, _MASTER_KEY_VARIANTS_ROTATED_CACHE
    if include_rotations:
        if _MASTER_KEY_VARIANTS_ROTATED_CACHE is not None:
            return _MASTER_KEY_VARIANTS_ROTATED_CACHE
    else:
        if _MASTER_KEY_VARIANTS_CACHE is not None:
            return _MASTER_KEY_VARIANTS_CACHE

    if generate_all_key_variants is not None and get_master_dictionary is not None:
        words = get_master_dictionary()
        variants = []
        for w in words:
            vars_for_w = generate_all_key_variants(w, include_rotations=include_rotations)
            variants.extend(vars_for_w)
        if include_rotations:
            _MASTER_KEY_VARIANTS_ROTATED_CACHE = variants
        else:
            _MASTER_KEY_VARIANTS_CACHE = variants
        return variants
    else:
        fallback = [canonical_key_shifts(w) for w in CANONICAL_CRIBS]
        return fallback


def _get_master_key_buckets() -> Dict[int, Dict[str, Any]]:
    """
    Build and cache master dictionary variants grouped by natural key length L
    with deduplicated shift tuples stored as uint8 NumPy matrices.
    """
    global _MASTER_KEY_BUCKETS_CACHE
    if _MASTER_KEY_BUCKETS_CACHE is not None:
        return _MASTER_KEY_BUCKETS_CACHE

    base_variants = _get_master_key_variants(include_rotations=False)
    grouped: Dict[int, List[Tuple[str, str, Tuple[int, ...]]]] = {}
    seen_by_len: Dict[int, Set[Tuple[int, ...]]] = {}

    for mv in base_variants:
        if isinstance(mv, dict):
            sh = tuple(int(x) % M for x in mv.get("shifts", []))
            word = str(mv.get("word", ""))
            label = str(mv.get("label", "FORWARD"))
        else:
            sh = tuple(int(x) % M for x in mv)
            word = decode_runes(indices_to_runes(list(sh)))
            label = "FORWARD"
        L = len(sh)
        if L == 0:
            continue
        seen = seen_by_len.setdefault(L, set())
        if sh in seen:
            continue
        seen.add(sh)
        grouped.setdefault(L, []).append((word, label, sh))

    buckets: Dict[int, Dict[str, Any]] = {}
    for L, items in sorted(grouped.items()):
        mat = np.asarray([it[2] for it in items], dtype=np.uint8) if np is not None else [list(it[2]) for it in items]
        buckets[L] = {
            "shifts_mat": mat,
            "meta": items,
        }
    _MASTER_KEY_BUCKETS_CACHE = buckets
    return buckets


def _score_dictionary_natural_buckets(
    indices: Sequence[int],
    include_rotations: bool = False,
    cipher_mode: str = "vigenere",
    use_metal: bool = False,
    top_rerank: int = 48,
    top_emit: int = 6,
) -> Tuple[List[Dict[str, Any]], int]:
    """
    Evaluate master dictionary keys across natural key lengths 1 <= L <= min(max_L, max(16, n // 5))
    using vectorized NumPy (or Metal for large buckets), np.roll for cyclic rotations,
    base_word deduplication, and composite bigram/trigram re-ranking of top-48 survivors.
    Returns (top_candidates, total_hypotheses_evaluated).
    """
    n = len(indices)
    if n < 2:
        return [], 0
    buckets = _get_master_key_buckets()
    if not buckets:
        return [], 0

    max_L = max(buckets.keys())
    cap_L = min(max_L, max(16, n // 5))
    idx_list = list(indices)
    is_beaufort = (cipher_mode.lower() == "beaufort")

    survivors: List[Tuple[float, int, str, str, List[int]]] = []
    total_evals = 0

    for L in range(1, cap_L + 1):
        bucket = buckets.get(L)
        if not bucket:
            continue
        mat = bucket["shifts_mat"]
        meta = bucket["meta"]
        n_keys = len(meta)
        if n_keys == 0:
            continue

        if is_beaufort and compute_beaufort_t_table is not None:
            # compute_beaufort_t_table already normalizes each column by column length
            norm_tbl = compute_beaufort_t_table(idx_list, L, RUNIC_UNIGRAM_LOGP)
        else:
            raw_tbl = compute_t_table(idx_list, L)
            norm_tbl = [
                [v / max(1, (n - 1 - c) // L + 1) for v in raw_tbl[c]]
                for c in range(L)
            ]

        if np is not None and isinstance(mat, np.ndarray):
            tbl_np = np.asarray(norm_tbl, dtype=np.float64)
            ar_L = np.arange(L, dtype=np.int64)
            n_rots = L if (include_rotations and L > 1) else 1
            best_scores = np.full(n_keys, -1e9, dtype=np.float64)
            best_rots = np.zeros(n_keys, dtype=np.int64)

            for r in range(n_rots):
                rolled = mat if r == 0 else np.roll(mat, -r, axis=1)
                if (
                    r == 0
                    and use_metal
                    and n_keys >= 4096
                    and metal_score_keys_batch is not None
                    and is_metal_available()
                ):
                    sc_list = metal_score_keys_batch(norm_tbl, rolled, L, already_mod29=True)
                    sc = np.asarray(sc_list, dtype=np.float64)
                else:
                    sc = tbl_np[ar_L[None, :], rolled.astype(np.int64)].mean(axis=1)
                better = sc > best_scores
                best_scores[better] = sc[better]
                best_rots[better] = r
                total_evals += n_keys

            k_take = min(16, n_keys)
            top_idx = np.argpartition(-best_scores, k_take - 1)[:k_take] if n_keys > k_take else np.arange(n_keys)
            for idx_k in top_idx:
                i_k = int(idx_k)
                word, label, sh_tup = meta[i_k]
                r_best = int(best_rots[i_k])
                sh_list = list(sh_tup[r_best:] + sh_tup[:r_best]) if r_best else list(sh_tup)
                eff_label = f"{label}_ROT{r_best}" if r_best else label
                survivors.append((float(best_scores[i_k]), L, word, eff_label, sh_list))
        else:
            n_rots = L if (include_rotations and L > 1) else 1
            for word, label, sh_tup in meta:
                for r in range(n_rots):
                    sh_list = list(sh_tup[r:] + sh_tup[:r]) if r else list(sh_tup)
                    sc = sum(norm_tbl[c][sh_list[c]] for c in range(L)) / L
                    total_evals += 1
                    eff_label = f"{label}_ROT{r}" if r else label
                    survivors.append((sc, L, word, eff_label, sh_list))

    # Sort by unigram T-table score, deduplicate by base_word, take top_rerank
    survivors.sort(key=lambda x: -x[0])
    deduped: List[Tuple[float, int, str, str, List[int]]] = []
    seen_words: Set[str] = set()
    for item in survivors:
        bw = item[2].upper() if item[2] else str(item[4])
        if bw in seen_words:
            continue
        seen_words.add(bw)
        deduped.append(item)
        if len(deduped) >= top_rerank:
            break

    # Re-rank top_rerank unigram survivors with full composite scoring (unigram+bigram+trigram+lexical)
    reranked: List[Dict[str, Any]] = []
    for _, L, word, label, sh_list in deduped:
        if is_beaufort:
            dec = [(sh_list[i % L] - idx_list[i]) % M for i in range(n)]
        else:
            dec = [(idx_list[i] - sh_list[i % L]) % M for i in range(n)]
        comp_sc = score_composite_runes(dec)
        reranked.append({
            "period": L,
            "word": word,
            "label": label,
            "shifts": sh_list,
            "dec": dec,
            "comp_score": comp_sc,
        })

    reranked.sort(key=lambda x: -x["comp_score"])
    return reranked[:top_emit], total_evals


# =============================================================================
# 6. Known-Plaintext & Crib Dragging Engine (Section 6)
# =============================================================================

def mod_inverse_gf29(a: int) -> int:
    """Multiplicative inverse in GF(29) via Fermat's Little Theorem."""
    a_mod = a % M
    if a_mod == 0:
        raise ZeroDivisionError("Zero has no inverse in GF(29)")
    return pow(a_mod, M - 2, M)


def berlekamp_massey_gf29(sequence: List[int]) -> Tuple[int, List[int]]:
    """
    Berlekamp-Massey algorithm over GF(29).
    Returns (linear_complexity_L, connection_polynomial_c).
    A stream generated by an LFSR of length L has linear complexity L.
    Fibonacci has LC=2; constant streams have LC=1; affine counters have LC=2.
    """
    n = len(sequence)
    c = [1]
    b = [1]
    L = 0
    m = 1
    b_val = 1

    for i in range(n):
        # Discrepancy d
        d = sequence[i]
        for j in range(1, L + 1):
            if j < len(c):
                d = (d + c[j] * sequence[i - j]) % M

        if d == 0:
            m += 1
        else:
            t = list(c)
            scale = (d * mod_inverse_gf29(b_val)) % M
            while len(c) < len(b) + m:
                c.append(0)
            for j in range(len(b)):
                c[j + m] = (c[j + m] - scale * b[j]) % M

            if 2 * L <= i:
                L = i + 1 - L
                b = t
                b_val = d
                m = 1
            else:
                m += 1

    return L, c


def detect_finite_differences(sequence: List[int]) -> Optional[int]:
    """
    Detects low-order algebraic polynomial streams:
    Order 0: Constant keystream (k_i = c)
    Order 1: Linear counter (k_i = a*i + b, 1st difference is constant)
    Order 2: Quadratic counter (k_i = a*i^2 + b*i + c, 2nd difference is constant)
    """
    if len(sequence) < 4:
        return None

    if len(set(sequence)) == 1:
        return 0

    cur = list(sequence)
    for order in range(1, 3):
        diffs = [(cur[i + 1] - cur[i]) % M for i in range(len(cur) - 1)]
        if len(set(diffs)) == 1:
            return order
        cur = diffs
    return None


class StreamHashBank:
    """
    Precomputed matched-filter bank of deterministic streams (primes, totients,
    Fibonacci, natural counters mod 29) indexed by L-symbol sliding window hashes.
    Provides O(1) identification of implied key fragments.
    """
    def __init__(self, window_size: int = 6, bank_length: int = 1000):
        self.window_size = window_size
        self.bank_length = bank_length
        self.hash_bank: Dict[Tuple[int, ...], str] = {}
        self._populate_bank()

    def _populate_bank(self):
        # 1. Primes stream mod 29
        primes = []
        c = 2
        while len(primes) < self.bank_length:
            if is_prime(c):
                primes.append(c % M)
            c += 1
        self._index_stream(primes, "PRIME_STREAM")

        # 2. Euler totients phi(p_k) mod 29
        totients = []
        c = 2
        while len(totients) < self.bank_length:
            if is_prime(c):
                totients.append((c - 1) % M)
            c += 1
        self._index_stream(totients, "TOTIENT_STREAM")

        # 3. Fibonacci mod 29
        fib = [0, 1]
        while len(fib) < self.bank_length:
            fib.append((fib[-1] + fib[-2]) % M)
        self._index_stream(fib, "FIBONACCI_STREAM")

        # 4. Affine counter streams (step 1 to 5)
        for step in range(1, 6):
            counter_stream = [(i * step) % M for i in range(self.bank_length)]
            self._index_stream(counter_stream, f"COUNTER_STEP_{step}")

    def _index_stream(self, stream: List[int], label: str):
        L = self.window_size
        for i in range(len(stream) - L + 1):
            window = tuple(stream[i:i + L])
            if window not in self.hash_bank:
                self.hash_bank[window] = f"{label}_OFFSET_{i}"

    def query_fragment(self, fragment: List[int]) -> Optional[str]:
        if len(fragment) < self.window_size:
            return None
        window = tuple(fragment[:self.window_size])
        return self.hash_bank.get(window)


HASH_BANK = StreamHashBank()


def drag_crib(
    ciphertext_indices: List[int],
    crib_text_or_runes: str,
    *,
    modes: Tuple[str, ...] = ("sub",),
    word_token_spans: Optional[List[Tuple[int, int]]] = None,
    aligned_only: bool = True,
    fuzzy: bool = False,
    max_skips: int = 0,
    max_mismatches: int = 0,
) -> List[dict]:
    """
    Slides a crib word across candidate positions of the ciphertext under
    Z_29 modes ('sub', 'beaufort', 'add').
    Uses word-boundary alignment when word_token_spans is provided for single-word cribs,
    and skips redundant Berlekamp-Massey synthesis on 'add' when 'sub' is also evaluated.
    When fuzzy=True or max_skips > 0 or max_mismatches > 0, delegates to skip/mismatch-tolerant
    fuzzy crib dragging in ciphers.isomorph.
    """
    if fuzzy or max_skips > 0 or max_mismatches > 0:
        from ciphers.isomorph import drag_crib_fuzzy

        return drag_crib_fuzzy(
            ciphertext_indices,
            crib_text_or_runes,
            modes=modes,
            max_skips=max(1, max_skips) if (fuzzy and max_skips == 0) else max_skips,
            max_mismatches=max_mismatches,
            word_token_spans=word_token_spans,
            aligned_only=aligned_only,
        )
    crib_indices = clean_runes_to_indices(crib_text_or_runes)
    c_len = len(crib_indices)
    n = len(ciphertext_indices)
    if c_len < 3 or n < c_len:
        return []

    is_phrase = any(ch.isspace() or ch in _PRESERVED_SEP_CHARS for ch in str(crib_text_or_runes))
    if aligned_only and word_token_spans and not is_phrase:
        offsets = [pos for pos, tok_len in word_token_spans if tok_len == c_len and pos + c_len <= n]
    else:
        offsets = list(range(n - c_len + 1))

    if not offsets:
        return []

    sub_enabled = "sub" in modes
    hits: List[dict] = []
    for j in offsets:
        window = ciphertext_indices[j : j + c_len]
        for mode in modes:
            if mode == "beaufort":
                implied_k = [(window[i] + crib_indices[i]) % M for i in range(c_len)]
            elif mode == "add":
                implied_k = [(crib_indices[i] - window[i]) % M for i in range(c_len)]
            else:
                implied_k = [(window[i] - crib_indices[i]) % M for i in range(c_len)]

            # Variant Beaufort ('add') has K_add = -K_sub (mod 29), so LFSR synthesis in F_29
            # yields identical minimal polynomial and identical reconstructed plaintext as 'sub'.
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

            if is_linear or (poly_order is not None) or bank_match or is_word:
                hits.append({
                    "position": j,
                    "crib": crib_text_or_runes,
                    "cipher_mode": mode,
                    "implied_key_indices": implied_k,
                    "implied_key_runes": implied_runes,
                    "linear_complexity": lc,
                    "algebraic_order": poly_order,
                    "bank_match": bank_match,
                    "is_lexicon_word": is_word,
                })

    return hits


# =============================================================================
# 7. Deterministic Stream Sweeps & Clocking (Section 7 & 8)
# =============================================================================

_STREAM_CACHE: Dict[int, Dict[str, List[int]]] = {}


def _get_deterministic_streams(min_len: int) -> Dict[str, List[int]]:
    """Build and cache deterministic GF(29) mathematical streams up to min_len."""
    cached_len = max(_STREAM_CACHE.keys()) if _STREAM_CACHE else 0
    if cached_len >= min_len:
        return _STREAM_CACHE[cached_len]

    prime_stream: List[int] = []
    totient_stream: List[int] = []
    c = 2
    while len(prime_stream) < min_len:
        if is_prime(c):
            prime_stream.append(c % M)
            totient_stream.append((c - 1) % M)
        c += 1

    fib_stream = [0, 1]
    while len(fib_stream) < min_len:
        fib_stream.append((fib_stream[-1] + fib_stream[-2]) % M)

    streams: Dict[str, List[int]] = {
        "TOTIENT_STREAM": totient_stream,
        "PRIME_STREAM": prime_stream,
        "FIBONACCI_STREAM": fib_stream,
    }
    for step in range(1, 6):
        streams[f"COUNTER_STEP_{step}"] = [(i * step) % M for i in range(min_len)]

    if diff_generate_sequence is not None:
        for seq_name in (
            "mobius",
            "liouville",
            "carmichael",
            "sigma",
            "divisors_count",
            "omega_distinct",
            "omega_total",
        ):
            try:
                streams[f"DIFF_{seq_name.upper()}"] = diff_generate_sequence(seq_name, min_len, start=1, mod=M)
            except Exception:
                pass

    _STREAM_CACHE.clear()
    _STREAM_CACHE[min_len] = streams
    return streams


def sweep_deterministic_streams(
    indices: List[int],
    max_offset: int = 4000,
    f_skip: bool = False,
    cancel_event: Optional[threading.Event] = None,
) -> List[dict]:
    """
    Sweeps prime, totient, Fibonacci, and difference.py number-theoretic streams mod 29
    across offsets and modes (sub, add, beaufort), plus selective F-skip DP when f_skip=True.
    Accelerated via native_rk_scan_z29 when available.
    """
    n = len(indices)
    if n < 4:
        return []

    need_len = max_offset + n + 10
    streams = _get_deterministic_streams(need_len)

    c_bytes = bytes(i % M for i in indices)
    use_native = (native_rk_scan_z29 is not None and is_native_available())
    modes = (("sub", 0), ("add", 1), ("beaufort", 2))

    results: List[dict] = []
    for stream_name, stream in streams.items():
        if cancel_event is not None and cancel_event.is_set():
            break
        num_offsets = min(max_offset, max(0, len(stream) - n + 1))
        if num_offsets <= 0:
            continue
        k_bytes = bytes(x % M for x in stream[:num_offsets + n])

        for mode_name, mode_code in modes:
            top_offsets: List[int] = []
            if use_native:
                scores = native_rk_scan_z29(
                    c_bytes, k_bytes, 0, num_offsets, 1, mode_code, False, _UNIGRAM_FLAT, _BIGRAM_FLAT
                )
                if scores:
                    if np is not None:
                        sc_arr = np.asarray(scores, dtype=np.float64)
                        k_top = min(5, num_offsets)
                        top_idx = np.argpartition(-sc_arr, k_top - 1)[:k_top] if num_offsets > k_top else np.arange(num_offsets)
                        top_offsets = [int(i) for i in top_idx if float(sc_arr[i]) >= -3.95]
                    else:
                        ranked_idx = sorted(range(num_offsets), key=lambda i: -scores[i])[:5]
                        top_offsets = [i for i in ranked_idx if scores[i] >= -3.95]
            elif np is not None:
                c_np = np.asarray(indices, dtype=np.int64) % M
                s_np = np.asarray(stream[:num_offsets + n], dtype=np.int64) % M
                # Sliding windows of shape (num_offsets, n)
                win = np.lib.stride_tricks.sliding_window_view(s_np, n)[:num_offsets]
                if mode_code == 0:
                    dec_mat = (c_np[None, :] - win) % M
                elif mode_code == 1:
                    dec_mat = (c_np[None, :] + win) % M
                else:
                    dec_mat = (win - c_np[None, :]) % M
                u_sc = RUNIC_UNIGRAM_NP[dec_mat].mean(axis=1)
                b_sc = RUNIC_BIGRAM_NP[dec_mat[:, :-1], dec_mat[:, 1:]].mean(axis=1)
                sc_arr = 0.4 * u_sc + 0.6 * b_sc
                k_top = min(5, num_offsets)
                top_idx = np.argpartition(-sc_arr, k_top - 1)[:k_top] if num_offsets > k_top else np.arange(num_offsets)
                top_offsets = [int(i) for i in top_idx if float(sc_arr[i]) >= -3.95]
            else:
                top_offsets = list(range(min(250, num_offsets)))

            for offset in top_offsets:
                k_slice = stream[offset:offset + n]
                if mode_code == 0:
                    dec = [(indices[i] - k_slice[i]) % M for i in range(n)]
                elif mode_code == 1:
                    dec = [(indices[i] + k_slice[i]) % M for i in range(n)]
                else:
                    dec = [(k_slice[i] - indices[i]) % M for i in range(n)]
                score = score_composite_runes(dec)
                if score >= -3.35:
                    results.append({
                        "method": "DETERMINISTIC_STREAM" if mode_name == "sub" else f"DETERMINISTIC_STREAM_{mode_name.upper()}",
                        "stream": stream_name,
                        "mode": mode_name,
                        "offset": offset,
                        "score": score,
                        "plaintext_runes": indices_to_runes(dec),
                        "plaintext_latin": decode_runes(indices_to_runes(dec)),
                    })

    # Opt-in selective Fehu-skip variant on core streams
    if f_skip and any(val == 0 for val in indices):
        fskip_streams = ("TOTIENT_STREAM", "PRIME_STREAM", "FIBONACCI_STREAM")
        for stream_name in fskip_streams:
            if cancel_event is not None and cancel_event.is_set():
                break
            stream = streams.get(stream_name)
            if not stream:
                continue
            if solve_stream_selective_fskip is not None:
                for mode_name in ("sub", "add", "beaufort"):
                    hits_fs = solve_stream_selective_fskip(
                        indices,
                        stream,
                        max_offset=min(max_offset, 4000),
                        mode=mode_name,
                        bigram_logp=RUNIC_BIGRAM_LOGP,
                        unigram_logp=RUNIC_UNIGRAM_LOGP,
                        cancel_event=cancel_event,
                    )
                    for hit in (hits_fs or [])[:2]:
                        if hit and hit.get("dec_indices"):
                            dec = hit["dec_indices"]
                            score = score_composite_runes(dec)
                            if score >= -3.35:
                                results.append({
                                    "method": "DETERMINISTIC_STREAM_FEHU_SKIP",
                                    "stream": stream_name,
                                    "mode": mode_name,
                                    "offset": hit["offset"],
                                    "score": score,
                                    "skip_indices": sorted(hit.get("skip_indices", [])),
                                    "is_f_skip": True,
                                    "plaintext_runes": indices_to_runes(dec),
                                    "plaintext_latin": decode_runes(indices_to_runes(dec)),
                                })
            else:
                for offset in range(min(120, max_offset)):
                    dec = []
                    k_ptr = offset
                    for i in range(n):
                        if indices[i] == 0:
                            dec.append(0)
                        else:
                            dec.append((indices[i] - stream[k_ptr]) % M)
                            k_ptr += 1
                    score = score_composite_runes(dec)
                    if score >= -3.35:
                        results.append({
                            "method": "DETERMINISTIC_STREAM_FEHU_SKIP",
                            "stream": stream_name,
                            "offset": offset,
                            "score": score,
                            "plaintext_runes": indices_to_runes(dec),
                            "plaintext_latin": decode_runes(indices_to_runes(dec)),
                        })

    return sorted(results, key=lambda x: -x["score"])


# =============================================================================
# 8. Deep Sweeps: Affine mod 29, Autokey, Cross-Page (Section 9 & 10)
# =============================================================================

def sweep_affine_mod29(indices: List[int]) -> List[dict]:
    """
    Exhaustively scans all 812 affine transformations over GF(29):
    x -> (a * x + b) mod 29, where a in 1..28 and b in 0..28.
    Accelerated with native_score_z29_batch when available.
    """
    n = len(indices)
    if n < 4:
        return []

    hits: List[dict] = []
    if np is not None:
        idx_np = np.asarray(indices, dtype=np.int64) % M
        params = [(a, b, mod_inverse_gf29(a)) for a in range(1, M) for b in range(M)]
        a_inv = np.array([p[2] for p in params], dtype=np.int64)[:, None]
        b_arr = np.array([p[1] for p in params], dtype=np.int64)[:, None]
        dec_mat = (((idx_np[None, :] - b_arr) * a_inv) % M).astype(np.uint8)
        n_cands = len(params)
        batch_scores = None
        if native_score_z29_batch is not None and is_native_available():
            batch_scores = native_score_z29_batch(
                dec_mat.tobytes(), n, n_cands, _UNIGRAM_FLAT, _BIGRAM_FLAT
            )
        if batch_scores is None:
            u_sc = RUNIC_UNIGRAM_NP[dec_mat].mean(axis=1)
            b_sc = RUNIC_BIGRAM_NP[dec_mat[:, :-1], dec_mat[:, 1:]].mean(axis=1)
            batch_scores = (0.4 * u_sc + 0.6 * b_sc).tolist()

        top_idx = sorted(range(n_cands), key=lambda i: -batch_scores[i])[:24]
        for idx_c in top_idx:
            a, b, _ = params[idx_c]
            dec = dec_mat[idx_c].tolist()
            score = score_composite_runes(dec)
            if score >= -3.35:
                hits.append({
                    "method": "AFFINE_GF29",
                    "a": a,
                    "b": b,
                    "score": score,
                    "plaintext_runes": indices_to_runes(dec),
                    "plaintext_latin": decode_runes(indices_to_runes(dec)),
                })
        return sorted(hits, key=lambda x: -x["score"])

    for a in range(1, M):
        inv_a = mod_inverse_gf29(a)
        for b in range(M):
            dec = [((val - b) * inv_a) % M for val in indices]
            score = score_composite_runes(dec)
            if score >= -3.35:
                hits.append({
                    "method": "AFFINE_GF29",
                    "a": a,
                    "b": b,
                    "score": score,
                    "plaintext_runes": indices_to_runes(dec),
                    "plaintext_latin": decode_runes(indices_to_runes(dec)),
                })
    return sorted(hits, key=lambda x: -x["score"])


def cross_page_running_key_scan(
    ciphertext_indices: List[int],
    source_runes_or_indices: Union[str, List[int]],
    source_name: str = "SOURCE_PAGE",
    use_metal: bool = True,
    modes: Sequence[str] = ("sub", "add", "beaufort"),
) -> List[dict]:
    """
    Correlates ciphertext with another Liber Primus page or plain text
    acting as a running key across modes (sub, add, beaufort),
    accelerated via Metal GPU or C99 native_rk_scan_z29.
    """
    c_indices = ciphertext_indices
    s_indices = clean_runes_to_indices(source_runes_or_indices) if isinstance(source_runes_or_indices, str) else source_runes_or_indices
    n = len(c_indices)
    s_len = len(s_indices)
    if n < 4 or s_len < n:
        return []

    num_offsets = s_len - n + 1
    mode_map = {"sub": 0, "add": 1, "beaufort": 2}
    c_bytes = bytes(x % M for x in c_indices)
    k_bytes = bytes(x % M for x in s_indices)
    use_metal_rk = bool(use_metal and metal_scan_running_key is not None and is_metal_available() and s_len >= n + 16)
    use_native_rk = bool(native_rk_scan_z29 is not None and is_native_available() and s_len >= n)

    results: List[dict] = []
    for mode_name in modes:
        mode_code = mode_map.get(mode_name, 0)
        cand_offsets: List[int] = []
        if use_metal_rk:
            m_hits = metal_scan_running_key(
                c_bytes, k_bytes, _UNIGRAM_FLAT, _BIGRAM_FLAT, mode_code=mode_code, step=1, top_k=10
            )
            if m_hits:
                cand_offsets = [off for sc, off in m_hits if sc >= -3.95]
        elif use_native_rk:
            scores = native_rk_scan_z29(
                c_bytes, k_bytes, 0, num_offsets, 1, mode_code, False, _UNIGRAM_FLAT, _BIGRAM_FLAT
            )
            if scores:
                ranked = sorted(range(num_offsets), key=lambda i: -scores[i])[:10]
                cand_offsets = [off for off in ranked if scores[off] >= -3.95]
        else:
            cand_offsets = list(range(num_offsets))

        for offset in cand_offsets:
            window = s_indices[offset:offset + n]
            w_len = len(window)
            if mode_code == 0:
                dec = [(c_indices[i] - window[i]) % M for i in range(w_len)]
            elif mode_code == 1:
                dec = [(c_indices[i] + window[i]) % M for i in range(w_len)]
            else:
                dec = [(window[i] - c_indices[i]) % M for i in range(w_len)]
            score = score_composite_runes(dec)
            if score >= -3.35:
                results.append({
                    "method": "RUNNING_KEY_CROSS_PAGE" if mode_name == "sub" else f"RUNNING_KEY_CROSS_PAGE_{mode_name.upper()}",
                    "source": source_name,
                    "mode": mode_name,
                    "offset": offset,
                    "score": score,
                    "plaintext_runes": indices_to_runes(dec),
                    "plaintext_latin": decode_runes(indices_to_runes(dec)),
                })
    return sorted(results, key=lambda x: -x["score"])


# =============================================================================
# 9. Statistical Significance & Surrogate Shuffle Testing (Section 13)
# =============================================================================

class SurrogateTestResult(tuple):
    """Rich tuple (mean_null, std_null, z_score, is_significant) with p_value, p_adj, e_value, e_value_adj, z_crit, trials."""
    def __new__(
        cls,
        mean_null: float,
        std_null: float,
        z_score: float,
        is_significant: bool,
        p_value: float = 1.0,
        p_adj: float = 1.0,
        trials: int = 50,
        e_value: float = 1.0,
        e_value_adj: float = 1.0,
        z_crit: float = 4.0,
        e_value_betting: float = 1.0,
        e_value_ulr: float = 1.0,
        anytime_p_value: float = 1.0,
        stop_reason: str = "completed",
    ):
        instance = super().__new__(cls, (mean_null, std_null, z_score, is_significant))
        instance.mean_null = mean_null
        instance.std_null = std_null
        instance.z_score = z_score
        instance.is_significant = is_significant
        instance.p_value = p_value
        instance.p_adj = p_adj
        instance.trials = trials
        instance.e_value = e_value
        instance.e_value_adj = e_value_adj
        instance.z_crit = z_crit
        instance.e_value_betting = e_value_betting
        instance.e_value_ulr = e_value_ulr
        instance.anytime_p_value = anytime_p_value
        instance.stop_reason = stop_reason
        return instance


def compute_z_crit(n_eff: int, alpha: float = 0.05) -> float:
    """Adaptive multiple-testing critical Z threshold: max(4.0, norm_ppf(1 - alpha / N_eff))."""
    p_target = 1.0 - max(1e-12, min(0.5, float(alpha))) / max(1, int(n_eff))
    return max(4.0, float(norm_ppf(p_target)))


def _repair_doublet_excess(shuffled: List[int], max_doublets: int, rng: random.Random) -> None:
    """In-place lightweight non-adjacent swap repair to preserve low doublet rate in surrogate permutations."""
    n = len(shuffled)
    if n < 5:
        return
    dup_positions = [i for i in range(n - 1) if shuffled[i] == shuffled[i + 1]]
    if len(dup_positions) <= max_doublets:
        return
    attempts = 0
    max_attempts = 4 * n
    while len(dup_positions) > max_doublets and attempts < max_attempts:
        attempts += 1
        i = dup_positions[attempts % len(dup_positions)]
        j = rng.randrange(n)
        if abs(j - i) <= 2 or abs(j - (i + 1)) <= 1:
            continue
        val_move = shuffled[i + 1]
        val_swap = shuffled[j]
        if val_move == val_swap:
            continue
        # Ensure swap neither keeps old doublet nor creates a new one at i+1 or j
        if val_swap == shuffled[i] or (i + 2 < n and val_swap == shuffled[i + 2]):
            continue
        if (j > 0 and val_move == shuffled[j - 1]) or (j + 1 < n and val_move == shuffled[j + 1]):
            continue
        shuffled[i + 1], shuffled[j] = val_swap, val_move
        dup_positions = [k for k in range(n - 1) if shuffled[k] == shuffled[k + 1]]


def _fit_gpd_tail_pvalue(sorted_null: List[float], candidate_score: float, z_score: float) -> float:
    """
    Continuous tail p-value via Hosking-Wallis PWM GPD fit (ciphers.eprocess.gpd_tail_pvalue),
    falling back to normal survival 0.5 * erfc(z / sqrt(2)) when GPD fit is empirical/degenerate.
    """
    gpd_res = gpd_tail_pvalue(candidate_score, sorted_null)
    if gpd_res.get("method") != "empirical":
        return max(1e-300, min(1.0, float(gpd_res["p_value"])))

    p_norm = 0.5 * math.erfc(z_score / math.sqrt(2.0))
    if p_norm <= 0.0 and z_score > 0.0:
        return 1e-300
    return max(1e-300, min(1.0, p_norm))


def _calibrated_e_value(p_value: float, n_eff: int = 1) -> Tuple[float, float]:
    """Vovk-Wang kappa=0.5 admissible p-to-e calibrator with multiple-testing adjustment."""
    p_safe = max(1e-300, min(1.0, p_value))
    e_val = min(1e100, 0.5 * (p_safe ** -0.5))
    e_adj = min(1e100, e_val / max(1, n_eff))
    return e_val, e_adj


def _sidak_or_bonferroni_padj(p_value: float, n_eff: int, bonferroni: bool = False) -> float:
    """Numerically stable multiple-testing adjusted p-value preserving p_adj >= p_value."""
    k = max(1, n_eff)
    if p_value <= 0.0:
        return 0.0
    if p_value >= 1.0:
        return 1.0
    if bonferroni or (k * p_value) < 1e-7:
        p_adj = min(1.0, p_value * k)
    else:
        p_adj = min(1.0, -math.expm1(k * math.log1p(-p_value)))
    return max(p_value, p_adj)


def sequential_mc_pvalue(
    stat_obs: float,
    shuffle_stat_fn: Callable[[], float],
    h: int = 10,
    n_max: int = 1000,
    rng: Optional[random.Random] = None,
    alternative: str = "greater",
) -> Tuple[float, int, int]:
    """
    Sequential Monte Carlo test (Besag-Clifford early-stopping test).
    Draws null samples sequentially and stops as soon as h exceedances are observed,
    or when n_max trials have been performed.

    Returns (p_hat, exceedances, total_trials).
    - Clear nulls (noise) exit early after ~10-20 shuffles.
    - True signal candidates run up to n_max, providing fine-grained p-value resolution (e.g. p < 0.001).
    """
    exceedances = 0
    trials = 0
    for l in range(1, n_max + 1):
        trials = l
        t_null = shuffle_stat_fn()
        if alternative == "greater":
            is_exceedance = t_null >= stat_obs
        else:
            is_exceedance = t_null <= stat_obs

        if is_exceedance:
            exceedances += 1
            if exceedances >= h:
                break

    p_hat = (exceedances + 1.0) / (trials + 1.0)
    return round(p_hat, 5), exceedances, trials


def surrogate_shuffle_test(
    indices: List[int],
    candidate_score: float,
    n_shuffles: int = 50,
    sequential: bool = False,
    h: int = 10,
    n_max: int = 1000,
    family: Optional[str] = None,
    n_trials: int = 1,
    seed: Optional[int] = 3301,
    n_eff: Optional[int] = None,
    cancel_event: Optional[threading.Event] = None,
    mc_mode: str = "besag_clifford",
    ulr_eta: float = 2.0,
) -> SurrogateTestResult:
    """
    Monte Carlo surrogate-data null distribution test with doublet-preserving permutation
    repair, continuous GPD/normal tail p-values when exceedances == 0, calibrated e-values,
    and adaptive Z_crit(N_eff) thresholding.
    """
    n = len(indices)
    if n < 4:
        return SurrogateTestResult(0.0, 0.0, 0.0, False, p_value=1.0, p_adj=1.0, trials=0, e_value=1.0, e_value_adj=1.0, z_crit=4.0)

    norm_in = [int(x) % M for x in indices]
    rng = random.Random(seed if seed is not None else 3301)
    null_scores: List[float] = []
    shuffled = list(norm_in)

    orig_doublets = sum(1 for i in range(n - 1) if norm_in[i] == norm_in[i + 1])
    orig_doublet_rate = orig_doublets / max(1, n - 1)
    preserve_doublets = orig_doublet_rate < 0.015
    max_allowed_doublets = orig_doublets + 1

    def draw_shuffle() -> float:
        rng.shuffle(shuffled)
        if preserve_doublets:
            _repair_doublet_excess(shuffled, max_allowed_doublets, rng)
        s = score_composite_runes(shuffled)
        null_scores.append(s)
        return s

    use_native_batch = (
        np is not None
        and native_score_trigram_batch is not None
        and is_native_available()
    )
    _batch_ctx: Optional[Tuple[Any, Any, Any, Any, Any, Any, int, Any, Any]] = None

    def _draw_batch(batch_k: int) -> Optional[List[float]]:
        nonlocal _batch_ctx
        if not use_native_batch or batch_k <= 0:
            return None
        if _batch_ctx is None:
            trigram_flat = _get_trigram_flat()
            ac = _get_ac_automaton()
            base_arr = (np.asarray(indices, dtype=np.int64) % M).astype(np.uint8)
            np_rng = np.random.default_rng(seed if seed is not None else 3301)
            _batch_ctx = (
                trigram_flat,
                ac["ac_next_np"],
                ac["ac_out_off_np"],
                ac["ac_out_words_np"],
                ac["word_weights_np"],
                ac["num_words"],
                base_arr,
                np_rng,
            )
        (
            trigram_flat,
            ac_next_np,
            ac_out_off_np,
            ac_out_words_np,
            word_weights_np,
            num_words,
            base_arr,
            np_rng,
        ) = _batch_ctx
        rows = np.ascontiguousarray(
            np_rng.permuted(np.broadcast_to(base_arr, (batch_k, n)), axis=1),
            dtype=np.uint8,
        )
        if preserve_doublets:
            dbl_counts = np.sum(rows[:, :-1] == rows[:, 1:], axis=1)
            bad_idx = np.nonzero(dbl_counts > max_allowed_doublets)[0]
            for bi in bad_idx:
                row_list = rows[int(bi)].tolist()
                _repair_doublet_excess(row_list, max_allowed_doublets, rng)
                rows[int(bi)] = row_list
        raw_scores = native_score_trigram_batch(
            rows,
            n,
            batch_k,
            _UNIGRAM_FLAT,
            _BIGRAM_FLAT,
            trigram_flat,
            ac_next=ac_next_np,
            ac_out_off=ac_out_off_np,
            ac_out_words=ac_out_words_np,
            word_weights=word_weights_np,
            num_words=num_words,
        )
        if raw_scores is None:
            return None
        return [round(float(s), 4) for s in raw_scores]

    anytime_p_val = 1.0
    stop_reason = "completed"
    if sequential and mc_mode == "betting":
        bet_res = sequential_mc_betting(
            candidate_score,
            draw_shuffle,
            alpha=0.01,
            c=0.0085,
            n_max=n_max,
            seed=seed,
        )
        exceedances = bet_res.losses
        total_trials = bet_res.trials
        anytime_p_val = bet_res.anytime_p
        p_val = anytime_p_val
        stop_reason = bet_res.stopped_reason
    elif sequential:
        exceedances = 0
        total_trials = 0
        while total_trials < n_max and exceedances < h:
            if cancel_event is not None and cancel_event.is_set():
                break
            chunk = min(n_max - total_trials, max(1, h - exceedances))
            batch_scores = _draw_batch(chunk)
            if batch_scores is not None:
                null_scores.extend(batch_scores)
                total_trials += chunk
                exceedances += sum(1 for s in batch_scores if s >= candidate_score)
                continue
            t_null = draw_shuffle()
            total_trials += 1
            if t_null >= candidate_score:
                exceedances += 1
        p_val = round((exceedances + 1.0) / (max(1, total_trials) + 1.0), 5)
    else:
        remaining = n_shuffles
        while remaining > 0:
            if cancel_event is not None and cancel_event.is_set():
                break
            chunk = min(64, remaining)
            batch_scores = _draw_batch(chunk)
            if batch_scores is not None:
                null_scores.extend(batch_scores)
                remaining -= chunk
                continue
            draw_shuffle()
            remaining -= 1
        exceedances = sum(1 for s in null_scores if s >= candidate_score)
        total_trials = len(null_scores)
        p_val = (exceedances + 1.0) / (max(1, total_trials) + 1.0)

    if not null_scores:
        return SurrogateTestResult(0.0, 0.0, 0.0, False, p_value=1.0, p_adj=1.0, trials=0, e_value=1.0, e_value_adj=1.0, z_crit=4.0)

    mean_null = sum(null_scores) / len(null_scores)
    variance = sum((s - mean_null) ** 2 for s in null_scores) / len(null_scores)
    std_null = math.sqrt(variance) if variance > 1e-9 else 0.01
    z_score = (candidate_score - mean_null) / std_null

    if exceedances == 0 and not (sequential and mc_mode == "betting"):
        p_val = _fit_gpd_tail_pvalue(sorted(null_scores), candidate_score, z_score)
    else:
        p_val = round(p_val, 6)

    attempt_k = 1
    if n_trials <= 1 and count_attempts:
        try:
            attempt_k = max(1, count_attempts(family=family))
        except (OSError, RuntimeError, ValueError):
            attempt_k = 1

    eff_trials = max(1, int(n_eff)) if n_eff is not None else (n_trials if n_trials > 1 else attempt_k)
    p_adj = _sidak_or_bonferroni_padj(p_val, eff_trials, bonferroni=(n_trials > 1 and n_eff is None))
    if p_adj >= 1e-4:
        p_adj = round(p_adj, 6)

    e_val_betting = binomial_mixture_wealth(exceedances, total_trials, c=0.0085)
    e_val_ulr = ulr_besag_clifford_evalue(candidate_score, null_scores, eta=ulr_eta)
    if sequential and mc_mode == "betting":
        e_val = e_val_betting
        e_val_adj = min(1e100, e_val / max(1, eff_trials))
    else:
        e_val, e_val_adj = _calibrated_e_value(p_val, eff_trials)
    z_crit = compute_z_crit(eff_trials)
    score_floor = -3.20 if n < 100 else -3.10
    is_significant = (
        (z_score >= z_crit)
        and (p_adj < 0.01 or e_val_adj >= 100.0)
        and (candidate_score >= score_floor)
    )

    return SurrogateTestResult(
        round(mean_null, 4),
        round(std_null, 4),
        round(z_score, 2),
        is_significant,
        p_value=p_val,
        p_adj=p_adj,
        trials=total_trials,
        e_value=e_val,
        e_value_adj=e_val_adj,
        z_crit=round(z_crit, 4),
        e_value_betting=e_val_betting,
        e_value_ulr=e_val_ulr,
        anytime_p_value=anytime_p_val if (sequential and mc_mode == "betting") else p_val,
        stop_reason=stop_reason,
    )


# =============================================================================
# 9b. Structural & Out-of-Sample Validation Gates
# =============================================================================

_WORD_SEP_CHARS = frozenset({"•", "᛫", "᛬", "᛭"})
_PRESERVED_SEP_CHARS = frozenset({"•", "᛫", "᛬", "᛭", ";", ".", ",", ":", "-", "—", "⁘", "⁚", "⁖", "⁜"})


def _extract_word_boundaries(target_text: str, total_runes: int) -> List[int]:
    """Map Futhorc word separators or whitespace in target_text to rune split positions in 1..total_runes-1."""
    if not target_text or total_runes < 2:
        return []
    has_runes = any(c in INDEX_BY_RUNE for c in target_text)
    source = target_text if has_runes else latin_to_rune(target_text)
    bounds: Set[int] = set()
    r_pos = 0
    src_len = len(source)
    for idx, ch in enumerate(source):
        if ch in INDEX_BY_RUNE:
            r_pos += 1
        elif ch == "\n":
            prev_is_rune = idx > 0 and source[idx - 1] in INDEX_BY_RUNE
            next_is_rune = idx + 1 < src_len and source[idx + 1] in INDEX_BY_RUNE
            if not (prev_is_rune and next_is_rune) and 0 < r_pos < total_runes:
                bounds.add(r_pos)
        elif ch in _PRESERVED_SEP_CHARS or ch.isspace():
            if 0 < r_pos < total_runes:
                bounds.add(r_pos)
    return sorted(bounds)


def _format_decrypted_with_separators(dec_indices: Sequence[int], target_text: str) -> Tuple[str, str]:
    """Reconstruct decrypted runes and spaced Latin text preserving word/clause separators from target_text."""
    if not dec_indices:
        return "", ""
    has_runes = any(c in INDEX_BY_RUNE for c in target_text)
    template = target_text if has_runes else latin_to_rune(target_text)
    out_runes: List[str] = []
    ptr = 0
    n_dec = len(dec_indices)
    for ch in template:
        if ch in INDEX_BY_RUNE:
            if ptr < n_dec:
                out_runes.append(index_to_rune(dec_indices[ptr]))
                ptr += 1
        elif ch in _PRESERVED_SEP_CHARS or ch.isspace():
            out_runes.append(ch)
    if ptr < n_dec:
        out_runes.extend(index_to_rune(i) for i in dec_indices[ptr:])
    rune_str = re.sub(r"\n{3,}", "\n\n", "".join(out_runes)).strip()
    if not any(c in _PRESERVED_SEP_CHARS or c.isspace() for c in rune_str):
        rune_str = indices_to_runes(list(dec_indices))
    return rune_str, decode_runes(rune_str)


def viterbi_f_skip_decode(indices: Sequence[int], key_shifts: Sequence[int]) -> Tuple[List[int], Set[int], float]:
    """
    Exact O(n * p) Viterbi decoding under cleartext Fehu ('ᚠ' == 0) skip Vigenère:
    distinguishes true cleartext Fehu pass-through skips from accidental ciphertext Fehus.
    Returns (decoded_indices, inferred_skip_positions, normalized_log_score).
    """
    n = len(indices)
    p = len(key_shifts)
    if n == 0 or p == 0:
        return [], set(), -999.0

    L2 = RUNIC_BIGRAM_LOGP
    L1 = RUNIC_UNIGRAM_LOGP

    if rust_viterbi_f_skip is not None and is_rust_available():
        rust_res = rust_viterbi_f_skip(indices, key_shifts, L1, L2)
        if rust_res is not None:
            dec_rs, skips_rs, best_sc_rs = rust_res
            return dec_rs, skips_rs, round(best_sc_rs, 4)

    c0 = indices[0]
    states: Dict[Tuple[int, int], Tuple[float, bool, Optional[Tuple[int, int]]]] = {}
    back: List[Dict[Tuple[int, int], Tuple[bool, Optional[Tuple[int, int]]]]] = [{} for _ in range(n)]

    if c0 != 0:
        p0 = (c0 - key_shifts[0]) % M
        states[(1 % p, p0)] = (0.4 * L1[p0], False, None)
    else:
        states[(0, 0)] = (0.4 * L1[0], True, None)
        p0_ns = (-key_shifts[0]) % M
        if p0_ns != 0:
            states[(1 % p, p0_ns)] = (0.4 * L1[p0_ns], False, None)
    back[0] = {k: (v[1], v[2]) for k, v in states.items()}

    for i in range(1, n):
        ci = indices[i]
        nxt: Dict[Tuple[int, int], Tuple[float, bool, Optional[Tuple[int, int]]]] = {}
        for (ptr, prev_p), (sc, _, _) in states.items():
            if ci != 0:
                pi = (ci - key_shifts[ptr]) % M
                nptr = (ptr + 1) % p
                nsc = sc + 0.6 * L2[prev_p][pi] + 0.4 * L1[pi]
                st = (nptr, pi)
                if st not in nxt or nsc > nxt[st][0]:
                    nxt[st] = (nsc, False, (ptr, prev_p))
            else:
                nsc_s = sc + 0.6 * L2[prev_p][0] + 0.4 * L1[0]
                st_s = (ptr, 0)
                if st_s not in nxt or nsc_s > nxt[st_s][0]:
                    nxt[st_s] = (nsc_s, True, (ptr, prev_p))
                pi_ns = (-key_shifts[ptr]) % M
                if pi_ns != 0:
                    nptr = (ptr + 1) % p
                    nsc_ns = sc + 0.6 * L2[prev_p][pi_ns] + 0.4 * L1[pi_ns]
                    st_ns = (nptr, pi_ns)
                    if st_ns not in nxt or nsc_ns > nxt[st_ns][0]:
                        nxt[st_ns] = (nsc_ns, False, (ptr, prev_p))
        states = nxt
        back[i] = {k: (v[1], v[2]) for k, v in states.items()}

    if not states:
        return list(indices), set(), -999.0

    best_st = max(states.keys(), key=lambda k: states[k][0])
    best_sc = states[best_st][0] / max(1, n)
    dec = [0] * n
    skips: Set[int] = set()
    curr: Optional[Tuple[int, int]] = best_st
    for i in range(n - 1, -1, -1):
        assert curr is not None
        is_skip, prev_st = back[i][curr]
        dec[i] = curr[1]
        if is_skip:
            skips.add(i)
        curr = prev_st
    return dec, skips, round(best_sc, 4)


def _insert_viterbi_topk(slot: List[Tuple[float, int]], score: float, bp: int, k_cap: int) -> None:
    if len(slot) == k_cap:
        last_sc, last_bp = slot[-1]
        if score < last_sc or (score == last_sc and bp >= last_bp):
            return
    entry = (score, bp)
    pos = len(slot)
    for idx, (ex_sc, ex_bp) in enumerate(slot):
        if score > ex_sc or (score == ex_sc and bp < ex_bp):
            pos = idx
            break
    if pos < k_cap:
        slot.insert(pos, entry)
        if len(slot) > k_cap:
            slot.pop()


def viterbi_f_skip_decode_topk(
    indices: Sequence[int],
    key_shifts: Sequence[int],
    trigger_mask: int = 1,
    allow_reset: bool = False,
    allow_double_advance: bool = False,
    top_k: int = 1,
    cancel_event: Optional[threading.Event] = None,
) -> Tuple[List[Tuple[List[int], Set[int], float]], bool]:
    """
    Generalized trigger-mask list-Viterbi decoder with parity against trithemius_rs.
    Returns (paths, cancelled) where each path is (decoded_indices, interrupt_positions, norm_score).
    """
    eff_k = max(1, min(32, int(top_k)))
    n = len(indices)
    p = len(key_shifts)
    if n == 0 or p == 0:
        return [], False

    num_states = p * M
    if num_states > (1 << 25):
        raise ValueError(f"num_states {num_states} exceeds 2^25 limit")
    bp_bytes = n * num_states * eff_k * 4
    if bp_bytes > 256 * 1024 * 1024:
        raise ValueError(f"Viterbi backpointer buffer {bp_bytes} bytes exceeds 256 MB guard")

    L2 = RUNIC_BIGRAM_LOGP
    L1 = RUNIC_UNIGRAM_LOGP

    if rust_viterbi_f_skip_topk is not None and is_rust_available():
        rust_res = rust_viterbi_f_skip_topk(
            indices,
            key_shifts,
            L1,
            L2,
            trigger_mask=trigger_mask,
            allow_reset=allow_reset,
            allow_double_advance=allow_double_advance,
            top_k=eff_k,
            cancel_event=cancel_event,
        )
        if rust_res is not None:
            return rust_res

    if cancel_event is not None and cancel_event.is_set():
        return [], True

    idx_mod = [int(x) % M for x in indices]
    ks_mod = [int(x) % M for x in key_shifts]
    tmask = int(trigger_mask) & 0xFFFFFFFF
    state_mask = (1 << 25) - 1

    def _pack_bp(pst: int, tag: int, prank: int) -> int:
        return ((prank & 0x1F) << 27) | ((tag & 0x3) << 25) | (pst & state_mask)

    cur_states: List[List[Tuple[float, int]]] = [[] for _ in range(num_states)]
    back: List[Dict[int, List[int]]] = [{} for _ in range(n)]

    c0 = idx_mod[0]
    k0 = ks_mod[0]
    if ((tmask >> c0) & 1) == 0:
        p0 = (c0 + M - k0) % M
        st = (1 % p) * M + p0
        _insert_viterbi_topk(cur_states[st], 0.4 * L1[p0], _pack_bp(0, 0, 0), eff_k)
    else:
        _insert_viterbi_topk(cur_states[c0], 0.4 * L1[c0], _pack_bp(0, 1, 0), eff_k)
        if allow_double_advance:
            nptr2 = 2 % p
            if nptr2 != 0:
                _insert_viterbi_topk(cur_states[nptr2 * M + c0], 0.4 * L1[c0], _pack_bp(0, 3, 0), eff_k)
        p0_ns = (c0 + M - k0) % M
        nptr = 1 % p
        if p0_ns != c0 or nptr != 0:
            _insert_viterbi_topk(cur_states[nptr * M + p0_ns], 0.4 * L1[p0_ns], _pack_bp(0, 0, 0), eff_k)

    back[0] = {st: [bp for _, bp in entries] for st, entries in enumerate(cur_states) if entries}

    for i in range(1, n):
        if (i % 64 == 1) and cancel_event is not None and cancel_event.is_set():
            return [], True
        ci = idx_mod[i]
        triggered = ((tmask >> ci) & 1) == 1
        nxt_states: List[List[Tuple[float, int]]] = [[] for _ in range(num_states)]
        for ptr in range(p):
            k_ptr = ks_mod[ptr]
            ptr_base = ptr * M
            for prev_p in range(M):
                prev_st = ptr_base + prev_p
                prev_entries = cur_states[prev_st]
                if not prev_entries:
                    continue
                for r, (sc, _) in enumerate(prev_entries):
                    if not triggered:
                        pi = (ci + M - k_ptr) % M
                        nptr = (ptr + 1) % p
                        st = nptr * M + pi
                        nsc = sc + 0.6 * L2[prev_p][pi] + 0.4 * L1[pi]
                        _insert_viterbi_topk(nxt_states[st], nsc, _pack_bp(prev_st, 0, r), eff_k)
                    else:
                        b_score_pass = 0.6 * L2[prev_p][ci] + 0.4 * L1[ci]
                        _insert_viterbi_topk(
                            nxt_states[ptr_base + ci],
                            sc + b_score_pass,
                            _pack_bp(prev_st, 1, r),
                            eff_k,
                        )
                        if allow_reset and ptr != 0:
                            _insert_viterbi_topk(
                                nxt_states[ci],
                                sc + b_score_pass,
                                _pack_bp(prev_st, 2, r),
                                eff_k,
                            )
                        if allow_double_advance:
                            nptr2 = (ptr + 2) % p
                            if nptr2 != ptr and not (allow_reset and nptr2 == 0):
                                _insert_viterbi_topk(
                                    nxt_states[nptr2 * M + ci],
                                    sc + b_score_pass,
                                    _pack_bp(prev_st, 3, r),
                                    eff_k,
                                )
                        pi_ns = (ci + M - k_ptr) % M
                        nptr = (ptr + 1) % p
                        if pi_ns != ci or (nptr != ptr and not (allow_reset and nptr == 0)):
                            nsc_ns = sc + 0.6 * L2[prev_p][pi_ns] + 0.4 * L1[pi_ns]
                            _insert_viterbi_topk(
                                nxt_states[nptr * M + pi_ns],
                                nsc_ns,
                                _pack_bp(prev_st, 0, r),
                                eff_k,
                            )
        cur_states = nxt_states
        back[i] = {st: [bp for _, bp in entries] for st, entries in enumerate(cur_states) if entries}

    finals: List[Tuple[float, int, int]] = []
    for st, entries in enumerate(cur_states):
        for r, (sc, _) in enumerate(entries):
            if math.isfinite(sc):
                finals.append((sc, st, r))
    finals.sort(key=lambda item: (-item[0], item[1], item[2]))
    finals = finals[:eff_k]

    out: List[Tuple[List[int], Set[int], float]] = []
    for best_val, start_st, start_rank in finals:
        dec = [0] * n
        interrupts: Set[int] = set()
        curr_st = start_st
        curr_rank = start_rank
        for i in range(n - 1, -1, -1):
            dec[i] = curr_st % M
            bp = back[i][curr_st][curr_rank]
            pst = bp & state_mask
            tag = (bp >> 25) & 0x3
            prank = (bp >> 27) & 0x1F
            if tag != 0:
                interrupts.add(i)
            curr_st = pst
            curr_rank = prank
        out.append((dec, interrupts, best_val / n))
    return out, False


def _longest_fehu_free_segments(indices: Sequence[int], min_len: int = 8) -> List[Tuple[int, int]]:
    """Return top contiguous Fehu-free spans (start, end) sorted longest first."""
    segs: List[Tuple[int, int]] = []
    start = 0
    for i, val in enumerate(indices):
        if val == 0:
            if i - start >= min_len:
                segs.append((start, i))
            start = i + 1
    if len(indices) - start >= min_len:
        segs.append((start, len(indices)))
    segs.sort(key=lambda ab: -(ab[1] - ab[0]))
    return segs


def solve_f_skip_periodic_exact(indices: Sequence[int], period: int) -> Tuple[List[int], List[int], Set[int], float]:
    """
    Lightweight cleartext F-skip Vigenère periodic solver:
    combines solve_interrupter_bigram_exact(InterrupterConfig.fehu_skip()) with
    Fehu-free segment exact periodic fitting + cyclic rotation Viterbi F-skip decoding.
    Returns (best_key, decoded_indices, skip_positions, raw_score).
    """
    idx_list = list(indices)
    n = len(idx_list)
    if n < 2 or period <= 0:
        return [0] * max(1, period), idx_list, set(), -999.0

    best_key: List[int] = [0] * period
    best_dec: List[int] = idx_list
    best_skips: Set[int] = set()
    best_score = -999.0

    def _try_key(cand_k: List[int]) -> None:
        nonlocal best_key, best_dec, best_skips, best_score
        dec, skips, _ = viterbi_f_skip_decode(idx_list, cand_k)
        sc = score_composite_runes(dec)
        if sc > best_score:
            best_score = sc
            best_key = list(cand_k)
            best_dec = dec
            best_skips = skips

    # 1. Standard all-Fehu pause hypothesis
    k_naive, _ = solve_interrupter_bigram_exact(idx_list, period, config=InterrupterConfig.fehu_skip())
    _try_key(k_naive)

    # 2. Longest Fehu-free segment(s) exact periodic fit + cyclic rotations (resilient to accidental ct Fehus)
    segs = _longest_fehu_free_segments(idx_list, min_len=max(8, period + 2))
    for s0, s1 in segs[:2]:
        k_seg, _ = solve_periodic_bigram_exact(idx_list[s0:s1], period)
        for r in range(period):
            _try_key(k_seg[r:] + k_seg[:r])

    return best_key, best_dec, best_skips, best_score


def _extract_cand_decrypted_indices(cand: Dict[str, Any], indices: Sequence[int]) -> List[int]:
    """Extract full decrypted rune index stream from a candidate dict without resetting key phase."""
    pr = cand.get("plaintext_runes", "")
    if isinstance(pr, str) and pr:
        dec = clean_runes_to_indices(pr)
        if dec:
            return dec
    pl = cand.get("plaintext_latin", "")
    if isinstance(pl, str) and pl:
        dec = clean_runes_to_indices(pl)
        if dec:
            return dec
    ks = cand.get("key_shifts") or []
    if ks:
        p = len(ks)
        return [(indices[i] - ks[i % p]) % M for i in range(len(indices))]
    return list(indices)


def evaluate_piecewise_key_consistency(
    cand: Dict[str, Any],
    target_text: str,
    indices: Sequence[int],
    null_mean: float,
    null_std: float,
) -> Dict[str, Any]:
    """
    Piecewise multi-segment key consistency ('check a pezzi'):
    splits the candidate's full decrypted rune stream near word boundaries into K adaptive
    segments (K=1..4) without resetting key phase, and verifies uniform linguistic consistency.
    """
    dec_indices = _extract_cand_decrypted_indices(cand, indices)
    n = len(dec_indices)
    if n < 4:
        return {
            "k_segments": 1,
            "segment_scores": [],
            "segment_z_scores": [],
            "segment_bounds": [],
            "min_segment_score": -999.0,
            "mean_segment_score": -999.0,
            "segment_score_std": 0.0,
            "consistent_segment_ratio": 0.0,
            "best_phase_shift": None,
            "best_phase_shift_jump": 0.0,
            "segment_consistency_ok": False,
        }

    k_segs = 1 if n < 80 else (2 if n < 140 else (3 if n < 220 else 4))
    if k_segs == 1:
        bounds = [(0, n)]
    else:
        word_bounds = _extract_word_boundaries(target_text, n)
        splits = [0]
        min_seg = max(10, n // (2 * k_segs))
        tol = max(10, n // (3 * k_segs))
        for j in range(1, k_segs):
            ideal = round(j * n / k_segs)
            lo = splits[-1] + min_seg
            hi = n - (k_segs - j) * min_seg
            if lo > hi:
                lo = min(splits[-1] + 1, n - 1)
                hi = n - 1
            near = [b for b in word_bounds if lo <= b <= hi and abs(b - ideal) <= tol]
            chosen = min(near, key=lambda b: abs(b - ideal)) if near else max(lo, min(hi, ideal))
            splits.append(chosen)
        splits.append(n)
        bounds = [(splits[j], splits[j + 1]) for j in range(k_segs)]

    seg_scores: List[float] = []
    seg_zs: List[float] = []
    for a, b in bounds:
        s_j = score_composite_runes(dec_indices[a:b])
        z_j = round((s_j - null_mean) / null_std, 2) if null_std > 1e-6 else 0.0
        seg_scores.append(s_j)
        seg_zs.append(z_j)

    min_s = round(min(seg_scores), 4)
    mean_s = round(sum(seg_scores) / len(seg_scores), 4)
    std_s = round(math.sqrt(sum((s - mean_s) ** 2 for s in seg_scores) / len(seg_scores)), 4)
    consistent_ratio = round(sum(1 for s in seg_scores if s >= -3.35) / len(seg_scores), 4)

    # Diagnostic metadata for periodic candidates with K >= 2
    best_phase_shift: Optional[int] = None
    best_jump = 0.0
    period = int(cand.get("period", 0) or 0)
    key_shifts = cand.get("key_shifts") or []
    if k_segs >= 2 and period >= 2 and len(key_shifts) == period and len(indices) >= n:
        is_beaufort = "BEAUFORT" in str(cand.get("method", "")).upper() and "VARIANT" not in str(cand.get("method", "")).upper()
        best_jump_val = -999.0
        for delta in range(1, period):
            for seg_idx, (a, b) in enumerate(bounds):
                if is_beaufort:
                    alt_dec = [(key_shifts[(i + delta) % period] - indices[i]) % M for i in range(a, b)]
                else:
                    alt_dec = [(indices[i] - key_shifts[(i + delta) % period]) % M for i in range(a, b)]
                jump = score_composite_runes(alt_dec) - seg_scores[seg_idx]
                if jump > best_jump_val:
                    best_jump_val = jump
                    best_phase_shift = delta
        best_jump = round(best_jump_val, 4) if best_jump_val > -998.0 else 0.0

    consistency_ok = (k_segs == 1) or (min_s >= -3.65 and consistent_ratio >= 0.65)
    return {
        "k_segments": k_segs,
        "segment_scores": seg_scores,
        "segment_z_scores": seg_zs,
        "segment_bounds": bounds,
        "min_segment_score": min_s,
        "mean_segment_score": mean_s,
        "segment_score_std": std_s,
        "consistent_segment_ratio": consistent_ratio,
        "best_phase_shift": best_phase_shift,
        "best_phase_shift_jump": best_jump,
        "segment_consistency_ok": consistency_ok,
    }


def _solve_periodic_by_kind(
    seq: Sequence[int],
    period: int,
    solver_kind: str,
    cipher_mode: str = "vigenere",
) -> List[int]:
    """Dispatch periodic key fitting by solver variant name and cipher polarity."""
    seq_list = list(seq)
    if cipher_mode.lower() == "beaufort":
        comp_seq = [(28 - (x % M)) % M for x in seq_list]
        k_comp = _solve_periodic_by_kind(comp_seq, period, solver_kind, cipher_mode="vigenere")
        return [(28 - k) % M for k in k_comp]

    kind = solver_kind.upper()
    if kind == "SEPARABLE_UNIGRAM":
        return solve_separable_key(compute_t_table(seq_list, period))
    if kind == "MIC_GAUGE":
        k_mic, _ = align_columns_mic(seq_list, period)
        return k_mic
    if kind == "HILL_CLIMBING":
        k_ex, _ = solve_periodic_bigram_exact(seq_list, period)
        k_hc, _ = hill_climbing_coupled(seq_list, period, start_key=k_ex, restarts=2)
        return k_hc
    if kind == "FSKIP_EXACT_BIGRAM":
        k_fs, _, _, _ = solve_f_skip_periodic_exact(seq_list, period)
        return k_fs
    k_ex, _ = solve_periodic_bigram_exact(seq_list, period)
    return k_ex


def validate_periodic_holdout(
    indices: Sequence[int],
    period: int,
    solver_kind: str = "EXACT_BIGRAM",
    null_mean: Optional[float] = None,
    null_std: Optional[float] = None,
    cipher_mode: str = "vigenere",
) -> Dict[str, Any]:
    """
    Split-half out-of-sample holdout validation for unconstrained periodic candidates.
    Splits at m_split = (n // (2 * period)) * period to preserve phase alignment,
    fits on each half, and scores the opposite half.
    """
    n = len(indices)
    if period <= 1 or n < 4 * period or n < 100:
        return {
            "applicable": False,
            "period": period,
            "solver_kind": solver_kind,
            "holdout_score_1": None,
            "holdout_score_2": None,
            "mean_holdout_score": None,
            "mean_holdout_z": None,
            "holdout_ok": True,
        }

    idx_list = list(indices)
    if null_mean is None or null_std is None:
        base_sig = surrogate_shuffle_test(idx_list, -4.0, n_shuffles=25, seed=3301)
        null_mean = base_sig.mean_null
        null_std = base_sig.std_null

    m_split = (n // (2 * period)) * period
    half1 = idx_list[:m_split]
    half2 = idx_list[m_split:]

    k1 = _solve_periodic_by_kind(half1, period, solver_kind, cipher_mode=cipher_mode)
    k2 = _solve_periodic_by_kind(half2, period, solver_kind, cipher_mode=cipher_mode)

    if solver_kind.upper() == "FSKIP_EXACT_BIGRAM":
        # Unknown number of F-skips in first half can shift half2 phase by r in 0..p-1
        s2 = max(
            score_composite_runes(viterbi_f_skip_decode(half2, k1[r:] + k1[:r])[0])
            for r in range(period)
        )
        s1 = score_composite_runes(viterbi_f_skip_decode(half1, k2)[0])
        if s1 < -3.30:
            s1 = max(
                score_composite_runes(viterbi_f_skip_decode(half1, k2[r:] + k2[:r])[0])
                for r in range(period)
            )
    elif cipher_mode.lower() == "beaufort":
        dec2 = [(k1[i % period] - half2[i]) % M for i in range(len(half2))]
        dec1 = [(k2[i % period] - half1[i]) % M for i in range(len(half1))]
        s2 = score_composite_runes(dec2)
        s1 = score_composite_runes(dec1)
    else:
        dec2 = [(half2[i] - k1[i % period]) % M for i in range(len(half2))]
        dec1 = [(half1[i] - k2[i % period]) % M for i in range(len(half1))]
        s2 = score_composite_runes(dec2)
        s1 = score_composite_runes(dec1)

    mean_score = round((s1 + s2) / 2.0, 4)
    mean_z = round((mean_score - null_mean) / null_std, 2) if null_std > 1e-6 else 0.0
    holdout_ok = (mean_z >= 3.0) and (mean_score >= -3.30)

    return {
        "applicable": True,
        "period": period,
        "solver_kind": solver_kind,
        "m_split": m_split,
        "holdout_score_1": s1,
        "holdout_score_2": s2,
        "mean_holdout_score": mean_score,
        "mean_holdout_z": mean_z,
        "holdout_ok": holdout_ok,
    }


def validate_column_key_sensitivity(
    indices: Sequence[int],
    key_shifts: Sequence[int],
    skip_indices: Optional[Set[int]] = None,
    cipher_mode: str = "vigenere",
) -> Dict[str, Any]:
    """
    Leave-One-Column-Out (LOCO) column sensitivity ('cliff') check for period p > 2.
    Perturbs each column k_j -> (k_j + delta) % 29 and verifies at least 80% of columns
    produce a meaningful score drop Delta_j > 0.25 / p relative to median perturbation.
    """
    p = len(key_shifts)
    n = len(indices)
    if p <= 2 or n < 4:
        return {
            "applicable": False,
            "period": p,
            "column_deltas": [],
            "threshold": 0.0,
            "active_columns": p,
            "active_column_ratio": 1.0,
            "column_cliff_ok": True,
        }

    idx_list = list(indices)
    ks_base = [int(k) % M for k in key_shifts]
    is_beaufort = (cipher_mode.lower() == "beaufort")

    def _decode_with_key(ks: List[int]) -> List[int]:
        if skip_indices is None:
            if is_beaufort:
                return [(ks[i % p] - idx_list[i]) % M for i in range(n)]
            return [(idx_list[i] - ks[i % p]) % M for i in range(n)]
        out: List[int] = []
        ptr = 0
        for i, c_val in enumerate(idx_list):
            if i in skip_indices and c_val == 0:
                out.append(0)
            else:
                if is_beaufort:
                    out.append((ks[ptr % p] - c_val) % M)
                else:
                    out.append((c_val - ks[ptr % p]) % M)
                ptr += 1
        return out

    base_score = score_composite_runes(_decode_with_key(ks_base))
    deltas: List[float] = []
    for j in range(p):
        orig_kj = ks_base[j]
        perturbed_scores: List[float] = []
        trial_k = list(ks_base)
        for delta in range(1, M):
            trial_k[j] = (orig_kj + delta) % M
            perturbed_scores.append(score_composite_runes(_decode_with_key(trial_k)))
        med_s = statistics.median(perturbed_scores)
        deltas.append(round(base_score - med_s, 4))

    thresh = 0.25 / p
    active_cols = sum(1 for d in deltas if d > thresh)
    active_ratio = round(active_cols / p, 4)
    return {
        "applicable": True,
        "period": p,
        "column_deltas": deltas,
        "threshold": round(thresh, 5),
        "active_columns": active_cols,
        "active_column_ratio": active_ratio,
        "column_cliff_ok": active_ratio >= 0.80,
    }


def _estimate_optimizer_matched_null(
    indices: Sequence[int],
    period: int,
    solver_kind: str,
    cache: Dict[Tuple[Any, ...], Tuple[float, float]],
    n_surrogates: int = 60,
    seed: int = 3301,
    cipher_mode: str = "vigenere",
    cancel_event: Optional[threading.Event] = None,
) -> Tuple[float, float]:
    """
    Estimate optimizer-matched null (mean, std) by running the same periodic solver
    on M=60 doublet-preserving shuffled surrogates, cached per
    (n, period, solver_kind, polarity, round(ic_cipher, 3)).
    """
    n = len(indices)
    kind = solver_kind.upper()
    polarity = cipher_mode.lower()
    ic_cipher = compute_unigram_ic(list(indices))
    cache_key = (n, period, kind, polarity, round(ic_cipher, 3))
    if cache_key in cache:
        return cache[cache_key]

    rng = random.Random(seed + period * 17)
    shuffled = list(indices)
    orig_doublets = sum(1 for i in range(n - 1) if indices[i] == indices[i + 1])
    preserve_doublets = (orig_doublets / max(1, n - 1)) < 0.015
    max_allowed_doublets = orig_doublets + 1

    null_scores: List[float] = []
    for _ in range(n_surrogates):
        if cancel_event is not None and cancel_event.is_set():
            break
        rng.shuffle(shuffled)
        if preserve_doublets:
            _repair_doublet_excess(shuffled, max_allowed_doublets, rng)
        if kind == "FSKIP_EXACT_BIGRAM":
            _, dec, _, sc = solve_f_skip_periodic_exact(shuffled, period)
            null_scores.append(sc)
        else:
            k_sh = _solve_periodic_by_kind(shuffled, period, kind, cipher_mode=cipher_mode)
            if polarity == "beaufort":
                dec = [(k_sh[i % period] - shuffled[i]) % M for i in range(n)]
            else:
                dec = [(shuffled[i] - k_sh[i % period]) % M for i in range(n)]
            null_scores.append(score_composite_runes(dec))

    if not null_scores:
        return (-3.45, 0.15)
    mu = sum(null_scores) / len(null_scores)
    var = sum((s - mu) ** 2 for s in null_scores) / len(null_scores)
    std = math.sqrt(var) if var > 1e-9 else 0.01
    result = (round(mu, 4), round(std, 4))
    cache[cache_key] = result
    return result


# =============================================================================
# 10. Unified Cascade Solver & Ledger Integration
# =============================================================================

_HYPOTHESIS_FAMILIES = (
    "canonical",
    "periodic_free",
    "dict_vigenere",
    "dict_beaufort",
    "f_skip",
    "metal_compound",
    "streams",
    "crib_lfsr",
    "affine",
    "running_key",
    "autokey",
    "transposition",
    "masc",
    "progressive",
    "anti_repeat_beam",
    "hill29",
    "nonlinear_sbox",
    "spectral_masc",
    "route_2d",
    "quagmire",
    "gromark",
    "prng",
    "homophonic",
)


def _family_for_method(method: str) -> str:
    """Map a candidate method string to one of the registered hypothesis families."""
    m = method.upper()
    if "QUAGMIRE" in m:
        return "quagmire"
    if "GROMARK" in m:
        return "gromark"
    if "PRNG_" in m:
        return "prng"
    if "HOMOPHONIC" in m:
        return "homophonic"
    if "SKIP_BEAM" in m or "ANTI_REPEAT" in m or "FST_" in m:
        return "anti_repeat_beam"
    if "HILL_F29" in m or "AFFINE_HILL" in m:
        return "hill29"
    if "SBOX_" in m:
        return "nonlinear_sbox"
    if "SPECTRAL_MASC" in m or "HAFER_" in m:
        return "spectral_masc"
    if "ROUTE_2D" in m:
        return "route_2d"
    if "CANONICAL" in m or "CAESAR" in m:
        return "canonical"
    if "FSKIP" in m or "FEHU_SKIP" in m:
        return "f_skip"
    if "METAL_COMPOUND" in m or "COMPOUND_2WORD" in m:
        return "metal_compound"
    if "BEAUFORT" in m and ("EXACT_BIGRAM" in m or "SEPARABLE" in m or "MIC_GAUGE" in m or "HILL_CLIMBING" in m):
        return "periodic_free"
    if "BEAUFORT" in m:
        return "dict_beaufort"
    if "DICTIONARY" in m:
        return "dict_vigenere"
    if "STREAM" in m:
        return "streams"
    if "CRIB" in m or "LFSR" in m or "HASH_BANK" in m:
        return "crib_lfsr"
    if "AFFINE" in m:
        return "affine"
    if "RUNNING_KEY" in m:
        return "running_key"
    if "AUTOKEY" in m:
        return "autokey"
    if "TRANSPOSITION" in m or "COLUMNAR" in m or "RAIL_FENCE" in m or "REVERSAL" in m:
        return "transposition"
    if "MASC" in m:
        return "masc"
    if "PROGRESSIVE" in m or "WORD_RESET" in m or "TRITHEMIUS" in m:
        return "progressive"
    if "VIGENERE_PERIOD" in m or "EXACT_BIGRAM" in m or "SEPARABLE" in m or "MIC_GAUGE" in m or "HILL_CLIMBING" in m:
        return "periodic_free"
    return "canonical"


def _deduplicate_candidates(cands: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Deduplicate candidates by plaintext_runes, preferring tier=1 over tier=2
    and higher score, while preserving merged method names in 'aliases'.
    """
    by_pt: Dict[str, Dict[str, Any]] = {}
    for cand in cands:
        key = cand.get("plaintext_runes") or cand.get("plaintext_latin") or cand.get("candidate_id", "")
        existing = by_pt.get(key)
        if existing is None:
            cand.setdefault("aliases", [cand.get("method", "UNKNOWN")])
            by_pt[key] = cand
            continue
        aliases = existing.setdefault("aliases", [existing.get("method", "UNKNOWN")])
        m_name = cand.get("method", "UNKNOWN")
        if m_name not in aliases:
            aliases.append(m_name)
        c_tier = int(cand.get("tier", 1))
        e_tier = int(existing.get("tier", 1))
        c_sc = float(cand.get("score", -999.0))
        e_sc = float(existing.get("score", -999.0))
        if (c_tier < e_tier) or (c_tier == e_tier and c_sc > e_sc):
            cand["aliases"] = aliases
            by_pt[key] = cand
    return list(by_pt.values())


def _extend_lfsr_gf29(seed_seq: Sequence[int], conn_poly: Sequence[int], target_len: int) -> List[int]:
    """Extend a GF(29) sequence to target_len using its Berlekamp-Massey connection polynomial."""
    out = [int(x) % M for x in seed_seq]
    L = len(conn_poly) - 1
    if L <= 0 or len(out) < L:
        return out[:target_len]
    while len(out) < target_len:
        nxt = 0
        for j in range(1, L + 1):
            nxt = (nxt - conn_poly[j] * out[-j]) % M
        out.append(nxt)
    return out[:target_len]


def _decrypt_with_mode(cipher_indices: Sequence[int], key_seq: Sequence[int], mode: str) -> List[int]:
    """Decrypt cipher_indices using key_seq under Z_29 mode ('sub', 'beaufort', or 'add')."""
    m_len = len(key_seq)
    if m_len == 0:
        return list(cipher_indices)
    if mode == "beaufort":
        return [(key_seq[i % m_len] - cipher_indices[i]) % M for i in range(len(cipher_indices))]
    if mode == "add":
        return [(cipher_indices[i] + key_seq[i % m_len]) % M for i in range(len(cipher_indices))]
    return [(cipher_indices[i] - key_seq[i % m_len]) % M for i in range(len(cipher_indices))]


def _extend_lfsr_bidirectional_gf29(
    seed_seq: Sequence[int],
    conn_poly: Sequence[int],
    pos: int,
    total_len: int,
) -> Optional[List[int]]:
    """
    Extend an F_29 LFSR fragment observed at ciphertext offset `pos` forward to `total_len`
    and backward to index 0 when the connection polynomial has a non-zero constant term.
    """
    L = len(conn_poly) - 1
    if L <= 0 or len(seed_seq) < L:
        return None
    forward_part = _extend_lfsr_gf29(seed_seq, conn_poly, max(0, total_len - pos))
    if pos == 0:
        return forward_part[:total_len]

    c_L = int(conn_poly[L]) % M
    if c_L == 0:
        return None
    inv_c_L = mod_inverse_gf29(c_L)
    back_buf = list(reversed([int(x) % M for x in seed_seq[:L]]))
    prefix_rev: List[int] = []
    for _ in range(pos):
        # sum_{j=0}^{L} c_j s_{t-j} == 0 => s_{t-L} = -c_L^{-1} * sum_{j=0}^{L-1} c_j s_{t-j}
        acc = 0
        for j in range(L):
            acc = (acc + int(conn_poly[j]) * back_buf[-(L - j)]) % M
        prev_val = (-inv_c_L * acc) % M
        back_buf.append(prev_val)
        prefix_rev.append(prev_val)

    full_seq = list(reversed(prefix_rev)) + forward_part
    return full_seq[:total_len]


def _phase9b_sort_key(c: dict) -> tuple:
    raw_sc = c.get("score")
    sc_val = float(raw_sc) if isinstance(raw_sc, (int, float)) and math.isfinite(raw_sc) else float("-inf")
    return (-sc_val, str(c.get("key_latin", "")))


def crack_liber_primus(
    target_text: str,
    page_id: Optional[str] = None,
    deep: bool = False,
    top_k: int = 5,
    randomize: bool = False,
    include_rotations: bool = False,
    crib_limit: Optional[int] = None,
    seed: Optional[int] = None,
    use_metal: bool = True,
    use_ane: bool = True,
    compound: bool = False,
    f_skip: bool = False,
    extended_dict: bool = False,
    force_retest_cribs: bool = False,
    aligned_cribs: bool = True,
    include_tier2b: bool = False,
    anti_repeat: bool = False,
    hill_dim: int = 0,
    sbox: bool = False,
    route_2d: bool = False,
    mc_mode: str = "besag_clifford",
    use_glm: bool = False,
    use_donation_fdr: bool = False,
    progress_callback: Optional[Callable[[Any], None]] = None,
    cancel_event: Optional[threading.Event] = None,
    defer_ledger_writes: bool = False,
    donation_scope: Optional[str] = None,
    initial_e_stream_state: Optional[Dict[str, Any]] = None,
    cached_triage: Optional[Dict[str, Any]] = None,
    cached_periods: Optional[Sequence[Any]] = None,
    skip_baseline: bool = False,
    interrupter_mode: Optional[str] = None,
    quagmire: bool = False,
    gromark: bool = False,
    prng: bool = False,
    prng_budget: int = 0,
    homophonic: bool = False,
) -> dict:
    """
    Full end-to-end staged cascade solver:
    1. Triage analysis (IC, kappa, bigram IC, classification)
    2. Key length consensus (Kasiski, difference periodogram, column IoC)
    3. Canonical Solved Liber Primus Methods
    4. Periodic Vigenère (Separable T-table, MIC gauge alignment, coupled hill climbing)
    5. Dictionary attack via T-table trick
    6. Beaufort T-Table Dictionary Matching
    7. Apple Silicon Metal GPU Compound Key Sweeps (w1 + w2)
    8. Deterministic stream sweeps (totients, primes, Fibonacci, counters with Fehu skip)
    9. Crib dragging with Berlekamp-Massey and stream hash bank
    10. Surrogate shuffle significance validation & SQLite ledger persistence
    """
    emitter = TelemetryEmitter(progress_callback) if TelemetryEmitter else None
    calc_steps: List[Dict[str, Any]] = []
    phase_timings_ms: Dict[str, float] = {}
    hypothesis_counts: Dict[str, int] = {fam: 0 for fam in _HYPOTHESIS_FAMILIES}
    effective_seed = (
        int(seed)
        if seed is not None
        else (random.SystemRandom().randint(1, 2**31 - 1) if randomize else 3301)
    )
    early_exit = False
    norm_interrupter_mode: Optional[str] = None
    if interrupter_mode is not None:
        raw_im = str(interrupter_mode).strip().upper().replace("-", "_")
        if raw_im not in ("NONE", "PLAINTEXT_PAUSE", "CIPHERTEXT_PASSTHROUGH"):
            raise ValueError(f"Unsupported interrupter_mode: {interrupter_mode!r}")
        norm_interrupter_mode = raw_im
    effective_interrupter_mode = norm_interrupter_mode or ("CIPHERTEXT_PASSTHROUGH" if f_skip else "NONE")
    effective_f_skip = False if norm_interrupter_mode in ("NONE", "PLAINTEXT_PAUSE") else (
        True if norm_interrupter_mode == "CIPHERTEXT_PASSTHROUGH" else bool(f_skip)
    )

    def _emit_calc(stage: str, module: str, formula: str, inputs: Dict[str, Any], result: str, verdict: str = "INFO"):
        c_dict = {
            "stage": stage,
            "module": module,
            "formula": formula,
            "inputs": inputs,
            "result": result,
            "verdict": verdict,
        }
        calc_steps.append(c_dict)
        if emitter:
            emitter.emit_calc(stage, module, formula, inputs, result, verdict)

    def _check_cancelled(phase_id: int, phase_name: str) -> bool:
        if cancel_event is not None and cancel_event.is_set():
            if emitter:
                emitter.emit_phase(phase_id, 10, phase_name, PhaseStatus.CANCELLED, message="Calculation cancelled by user")
            return True
        return False

    # Support passing a transcript file path directly (single line < 260 chars, os.path.isfile)
    if isinstance(target_text, str):
        stripped_target = target_text.strip()
        if "\n" not in stripped_target and len(stripped_target) < 260:
            file_candidate: Optional[str] = None
            if os.path.isfile(stripped_target):
                file_candidate = stripped_target
            else:
                rel_candidate = os.path.join(BASE_DIR, stripped_target)
                if ("/" in stripped_target or stripped_target.endswith((".md", ".txt"))) and os.path.isfile(rel_candidate):
                    file_candidate = rel_candidate
            if file_candidate is not None:
                if page_id is None:
                    page_id = stripped_target
                try:
                    from ciphers.solved_pages import extract_runes_from_file
                    target_text = extract_runes_from_file(file_candidate)
                except (ImportError, OSError):
                    try:
                        from solved_pages import extract_runes_from_file
                        target_text = extract_runes_from_file(file_candidate)
                    except (ImportError, OSError):
                        with open(file_candidate, "r", encoding="utf-8", errors="ignore") as fp:
                            target_text = fp.read()

    indices = clean_runes_to_indices(target_text)
    n = len(indices)
    if page_id is not None:
        page_key = page_id
    else:
        raw_digest = hashlib.sha256(indices_to_runes(indices).encode("utf-8")).hexdigest()[:12]
        page_key = f"raw_{raw_digest}"
    candidates: List[Dict[str, Any]] = []
    lambda_mdl = 0.55

    effective_donation_scope = donation_scope or f"page:{page_key}"
    mem_stream = (
        InMemoryDonationStream(effective_donation_scope, initial_state=initial_e_stream_state)
        if (defer_ledger_writes and InMemoryDonationStream is not None)
        else None
    )
    pending_canonical_attempts: List[Dict[str, Any]] = []
    pending_tested_keys: List[Dict[str, Any]] = []

    def _record_attempts(attempts: List[Dict[str, Any]], sync_vector: bool = False) -> None:
        if not attempts:
            return
        if defer_ledger_writes:
            pending_tested_keys.extend(attempts)
            return
        if record_attempts_batch:
            try:
                record_attempts_batch(attempts, sync_vector=sync_vector)
            except (OSError, RuntimeError, ValueError):
                pass

    def _log_canonical(
        page: Union[int, str],
        method: str,
        parameters: Dict[str, Any],
        input_digest: str,
        score: float,
        passed: bool,
        result_preview: str = "",
        interrupter_mode_tag: str = "NONE",
        unicity_status_tag: str = "IDENTIFIABLE",
    ) -> None:
        if defer_ledger_writes:
            pending_canonical_attempts.append({
                "page": page,
                "method": method,
                "parameters": parameters,
                "input_digest": input_digest,
                "score": float(score),
                "passed": bool(passed),
                "result_preview": result_preview,
                "interrupter_mode": interrupter_mode_tag,
                "unicity_status": unicity_status_tag,
            })
            return
        if log_canonical_attempt:
            try:
                log_canonical_attempt(
                    page=page,
                    method=method,
                    parameters=parameters,
                    input_digest=input_digest,
                    score=score,
                    passed=passed,
                    result_preview=result_preview,
                    interrupter_mode=interrupter_mode_tag,
                    unicity_status=unicity_status_tag,
                )
            except (OSError, RuntimeError, ValueError):
                pass

    def _eval_donation_elond(page: Union[int, str], family: str, e_value: float) -> Optional[Dict[str, Any]]:
        if defer_ledger_writes:
            if mem_stream is not None:
                return mem_stream.evaluate(page=page, family=family, e_value=e_value)
            return None
        if evaluate_and_record_donation_elond is not None:
            return evaluate_and_record_donation_elond(
                scope=effective_donation_scope,
                page=page,
                family=family,
                e_value=e_value,
            )
        return None

    def _attach_deferred_payload(res: Dict[str, Any]) -> Dict[str, Any]:
        win = res.get("winner")
        res.setdefault("interrupter_mode", effective_interrupter_mode)
        if "unicity_status" not in res:
            if isinstance(win, dict) and win.get("unicity_status"):
                res["unicity_status"] = str(win["unicity_status"])
            else:
                default_uni = classify_unicity("vigenere_periodic", max(1, n), period=1)
                res["unicity_status"] = str(default_uni.get("status", "IDENTIFIABLE"))
        if defer_ledger_writes:
            res["pending_ledger_writes"] = {
                "canonical_attempts": pending_canonical_attempts,
                "tested_keys": pending_tested_keys,
                "online_e_stream": mem_stream.pending_e_stream_rows() if mem_stream is not None else [],
            }
            res["e_stream_state"] = (
                mem_stream.snapshot() if mem_stream is not None else initial_e_stream_state
            )
        return res

    # Step 1: Triage
    if _check_cancelled(1, "Triage & Statistical Classification"):
        return _attach_deferred_payload({"page_id": page_key, "rune_count": n, "cancelled": True, "top_candidates": [], "winner": None, "calc_steps": calc_steps, "effective_seed": effective_seed, "early_exit": False, "hypothesis_counts": hypothesis_counts, "phase_timings_ms": phase_timings_ms})

    _t0 = time.perf_counter()
    if emitter:
        emitter.emit_phase(1, 10, "Triage & Statistical Classification", PhaseStatus.STARTED)
    triage = dict(cached_triage) if cached_triage is not None else triage_cipher(target_text)
    ic_val = triage.get("ic", 0.0)
    kap_val = triage.get("normalized_kappa", 0.0)
    ent_val = triage.get("conditional_entropy", 0.0)
    _emit_calc(
        stage="Phase 1: Triage",
        module="entropy / kasiski",
        formula="IC = sum(f_i * (f_i - 1)) / (N * (N - 1)); kappa = IC / IC_random",
        inputs={"N": n, "IC": round(ic_val, 4), "kappa": round(kap_val, 4), "Cond. Entropy": round(ent_val, 4)},
        result=f"Classification: {triage.get('classification', 'N/A')} (IC={ic_val:.4f}, kappa={kap_val:.4f}, Cond. Entropy={ent_val:.4f})",
        verdict="PASS" if kap_val > 1.1 else "INFO",
    )
    if emitter:
        emitter.emit_phase(1, 10, "Triage & Statistical Classification", PhaseStatus.COMPLETED)
    phase_timings_ms["phase_1"] = round((time.perf_counter() - _t0) * 1000.0, 2)

    # Step 2: Period estimation
    if _check_cancelled(2, "Key Length Consensus & Periodogram Comb"):
        return _attach_deferred_payload({"page_id": page_key, "rune_count": n, "cancelled": True, "top_candidates": [], "winner": None, "calc_steps": calc_steps, "effective_seed": effective_seed, "early_exit": False, "hypothesis_counts": hypothesis_counts, "phase_timings_ms": phase_timings_ms})

    _t0 = time.perf_counter()
    if emitter:
        emitter.emit_phase(2, 10, "Key Length Consensus & Periodogram Comb", PhaseStatus.STARTED)
    periods = list(cached_periods) if cached_periods is not None else consensus_key_length_estimation(target_text)
    top_period = periods[0][0] if periods else 1
    _emit_calc(
        stage="Phase 2: Period Estimation",
        module="kasiski / lagcoinc",
        formula="Consensus: argmax_m (Kasiski weighted GCD * Periodogram Comb * Column IoC * F-skip IoC)",
        inputs={"max_period": 24, "top_period": top_period, "top_5": [p[0] for p in periods[:5]]},
        result=f"Top candidate periods: {[p[0] for p in periods[:5]]}",
        verdict="INFO",
    )
    if emitter:
        emitter.emit_phase(2, 10, "Key Length Consensus & Periodogram Comb", PhaseStatus.COMPLETED)

    # Calibrate surrogate null baseline on ciphertext indices for real-time candidate Z-scores
    null_mean = -3.45
    null_std = 0.15
    try:
        baseline_sig = surrogate_shuffle_test(indices, -4.0, n_shuffles=30, seed=effective_seed, cancel_event=cancel_event)
        if baseline_sig and baseline_sig.std_null > 1e-6:
            null_mean = baseline_sig.mean_null
            null_std = baseline_sig.std_null
    except (ValueError, ZeroDivisionError, RuntimeError):
        pass
    phase_timings_ms["phase_2"] = round((time.perf_counter() - _t0) * 1000.0, 2)

    def _register_candidate(cand: dict) -> None:
        cand_id = f"cand_{len(candidates) + 1}"
        cand["candidate_id"] = cand_id
        cand.setdefault("tier", 1)
        if (
            not any(c in _PRESERVED_SEP_CHARS or c.isspace() for c in cand.get("plaintext_runes", ""))
            and any(c in _PRESERVED_SEP_CHARS or c.isspace() for c in target_text)
        ):
            dec_idx = _extract_cand_decrypted_indices(cand, indices)
            p_runes, p_latin = _format_decrypted_with_separators(dec_idx, target_text)
            cand["plaintext_runes"] = p_runes
            cand["plaintext_latin"] = p_latin
        if "raw_ngram_score" not in cand or "lexical_bonus" not in cand:
            dec_idx = _extract_cand_decrypted_indices(cand, indices)
            raw_ng, lex_b, raw_sc = score_ngram_and_bonus(dec_idx)
            cand.setdefault("raw_ngram_score", raw_ng)
            cand.setdefault("lexical_bonus", lex_b)
            cand.setdefault("raw_score", raw_sc)
            cand.setdefault("score", raw_sc)
        score = float(cand.get("score", 0.0))
        cand.setdefault("raw_score", score)
        cand.setdefault("family", _family_for_method(str(cand.get("method", "UNKNOWN"))))
        cand["cipher_name"] = cand.get("method", "UNKNOWN")
        z = (score - null_mean) / null_std if null_std > 1e-6 else 0.0
        cand["z_score"] = round(z, 2)
        candidates.append(cand)
        if emitter:
            emitter.emit_candidate(
                candidate_id=cand_id,
                method=cand.get("method", "UNKNOWN"),
                key=str(cand.get("key_latin") or cand.get("key_runes") or ""),
                score=score,
                threshold=None,
                plaintext_preview=cand.get("plaintext_latin", "")[:80],
                z_score=round(z, 2),
                metadata={"period": cand.get("period", 0), "tier": cand.get("tier", 1)},
            )

    def _register_dec_candidate(
        method: str,
        dec_indices: Sequence[int],
        key_shifts: Sequence[int],
        key_runes: str,
        key_latin: str,
        period: int,
        tier: int = 1,
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        dec_list = list(dec_indices)
        raw_ng, lex_b, raw_sc = score_ngram_and_bonus(dec_list)
        if tier == 2 and period > 0:
            sc = round(raw_sc - lambda_mdl * (period * math.log(M)) / max(1, n), 4)
        else:
            sc = raw_sc
        p_runes, p_latin = _format_decrypted_with_separators(dec_list, target_text)
        payload: Dict[str, Any] = {
            "method": method,
            "cipher_name": method,
            "family": _family_for_method(method),
            "tier": tier,
            "key_shifts": list(key_shifts),
            "key_runes": key_runes,
            "key_latin": key_latin,
            "period": period,
            "raw_ngram_score": raw_ng,
            "lexical_bonus": lex_b,
            "raw_score": raw_sc,
            "score": sc,
            "plaintext_runes": p_runes,
            "plaintext_latin": p_latin,
        }
        if extra:
            payload.update(extra)
        _register_candidate(payload)

    def _run_phase10_validation(cands_to_validate: List[Dict[str, Any]]) -> None:
        opt_null_cache: Dict[Tuple[Any, ...], Tuple[float, float]] = {}
        score_floor = -3.20 if n < 100 else -3.10
        try:
            from ciphers.al_kindi import (
                analyze_runic_lexical_coverage as _lexical_fn,
                doublet_rate_plausibility as _doublet_fn,
            )
        except ImportError:
            from al_kindi import (
                analyze_runic_lexical_coverage as _lexical_fn,
                doublet_rate_plausibility as _doublet_fn,
            )

        for rank_idx, cand in enumerate(cands_to_validate):
            dec_indices_cand = _extract_cand_decrypted_indices(cand, indices)
            cand_tier = int(cand.get("tier", 1))
            cand_period = int(cand.get("period", 0) or 0)
            cand_method = str(cand.get("method", ""))
            cand_fam = str(cand.get("family") or _family_for_method(cand_method))
            cand_cipher_mode = str(
                cand.get("cipher_mode")
                or ("beaufort" if ("BEAUFORT" in cand_method.upper() and "VARIANT" not in cand_method.upper()) else "vigenere")
            )
            cand_raw_ngram = float(cand.get("raw_ngram_score", cand.get("raw_score", cand.get("score", 0.0))))
            cand_raw_score = float(cand.get("raw_score", cand.get("score", 0.0)))

            solver_kind = "EXACT_BIGRAM"
            for sk in ("FSKIP_EXACT_BIGRAM", "EXACT_BIGRAM", "SEPARABLE_UNIGRAM", "MIC_GAUGE", "HILL_CLIMBING"):
                if sk in cand_method or (sk == "FSKIP_EXACT_BIGRAM" and "FSKIP" in cand_method):
                    solver_kind = sk
                    break

            n_eff_cand = (
                (M ** cand_period)
                if (cand_tier == 2 and cand_period >= 1)
                else max(1, hypothesis_counts.get(cand_fam, 0), len(candidates))
            )
            cand["n_eff"] = n_eff_cand

            sig_res = surrogate_shuffle_test(
                dec_indices_cand,
                cand_raw_score,
                n_shuffles=50,
                sequential=True,
                family=cand_method,
                n_eff=n_eff_cand,
                seed=effective_seed,
                cancel_event=cancel_event,
                mc_mode=mc_mode,
            )

            eff_null_mean = sig_res.mean_null
            eff_null_std = sig_res.std_null
            effective_z = sig_res.z_score
            p_val_eff = sig_res.p_value
            p_adj_eff = sig_res.p_adj
            e_val_eff = sig_res.e_value
            e_val_adj_eff = sig_res.e_value_adj
            z_crit_eff = sig_res.z_crit

            if cand_tier == 2 and cand_period >= 1:
                opt_mu, opt_std = _estimate_optimizer_matched_null(
                    indices,
                    cand_period,
                    solver_kind,
                    opt_null_cache,
                    n_surrogates=60,
                    seed=effective_seed,
                    cipher_mode=cand_cipher_mode,
                    cancel_event=cancel_event,
                )
                z_opt = round((cand_raw_score - opt_mu) / opt_std, 2) if opt_std > 1e-6 else 0.0
                eff_null_mean = opt_mu
                eff_null_std = opt_std
                effective_z = z_opt
                p_opt = 0.5 * math.erfc(z_opt / math.sqrt(2.0))
                if p_opt <= 0.0 and z_opt > 0.0:
                    p_opt = 1e-300
                p_val_eff = max(1e-300, min(1.0, p_opt))
                p_adj_eff = _sidak_or_bonferroni_padj(p_val_eff, n_eff_cand, bonferroni=False)
                e_val_eff, e_val_adj_eff = _calibrated_e_value(p_val_eff, n_eff_cand)
                z_crit_eff = round(compute_z_crit(n_eff_cand), 4)

            piecewise_res = evaluate_piecewise_key_consistency(
                cand, target_text, indices, sig_res.mean_null, sig_res.std_null
            )
            segment_consistency_ok = bool(piecewise_res["segment_consistency_ok"])

            if cand_tier == 2 and cand_period >= 2:
                holdout_res = validate_periodic_holdout(
                    indices,
                    cand_period,
                    solver_kind=solver_kind,
                    null_mean=sig_res.mean_null,
                    null_std=sig_res.std_null,
                    cipher_mode=cand_cipher_mode,
                )
            else:
                holdout_res = {
                    "applicable": False,
                    "period": cand_period,
                    "solver_kind": solver_kind,
                    "holdout_score_1": None,
                    "holdout_score_2": None,
                    "mean_holdout_score": None,
                    "mean_holdout_z": None,
                    "holdout_ok": True,
                }
            holdout_ok = bool(holdout_res["holdout_ok"])

            cand_shifts = cand.get("key_shifts") or []
            if cand_tier == 2 and cand_period > 2 and len(cand_shifts) == cand_period:
                skip_set = set(cand["skip_indices"]) if cand.get("skip_indices") else None
                loco_res = validate_column_key_sensitivity(
                    indices, cand_shifts, skip_indices=skip_set, cipher_mode=cand_cipher_mode
                )
            else:
                loco_res = {
                    "applicable": False,
                    "period": cand_period,
                    "column_deltas": [],
                    "threshold": 0.0,
                    "active_columns": cand_period,
                    "active_column_ratio": 1.0,
                    "column_cliff_ok": True,
                }
            column_cliff_ok = bool(loco_res["column_cliff_ok"])

            lex_res = _lexical_fn(cand.get("plaintext_latin", ""), cand.get("plaintext_runes"))
            word_coverage_ok = bool(lex_res["word_coverage_ok"])
            doublet_rate_ok, doublet_rate_val = _doublet_fn(dec_indices_cand)

            is_sig = bool(
                effective_z >= z_crit_eff
                and (p_adj_eff < 0.01 or e_val_adj_eff >= 100.0)
                and cand_raw_ngram >= score_floor
                and word_coverage_ok
                and doublet_rate_ok
                and segment_consistency_ok
                and holdout_ok
                and column_cliff_ok
            )

            sig_info = {
                "null_mean": eff_null_mean,
                "null_std": eff_null_std,
                "raw_null_mean": sig_res.mean_null,
                "raw_null_std": sig_res.std_null,
                "z_score": effective_z,
                "z_raw": sig_res.z_score,
                "z_crit": z_crit_eff,
                "p_value": p_val_eff,
                "p_adj": p_adj_eff,
                "e_value": e_val_eff,
                "e_value_adj": e_val_adj_eff,
                "n_eff": n_eff_cand,
                "raw_ngram_score": cand_raw_ngram,
                "score_floor": score_floor,
                "trials": sig_res.trials,
                "is_statistically_significant": is_sig,
                "is_significant": is_sig,
                "word_coverage_ok": word_coverage_ok,
                "doublet_rate_ok": doublet_rate_ok,
                "doublet_rate": doublet_rate_val,
                "segment_consistency_ok": segment_consistency_ok,
                "holdout_ok": holdout_ok,
                "column_cliff_ok": column_cliff_ok,
                "e_value_betting": sig_res.e_value_betting,
                "e_value_ulr": sig_res.e_value_ulr,
                "anytime_p_value": sig_res.anytime_p_value,
                "stop_reason": sig_res.stop_reason,
            }
            if use_donation_fdr:
                try:
                    fdr_res = _eval_donation_elond(
                        page=page_key,
                        family=cand_fam,
                        e_value=max(1e-12, float(e_val_eff)),
                    )
                    if fdr_res is not None:
                        sig_info["e_value_fdr"] = fdr_res.get("e_value", e_val_eff)
                        sig_info["e_alpha_t"] = fdr_res.get("alpha_t", 0.0)
                        sig_info["e_value_fdr_threshold"] = fdr_res.get("threshold_e", 0.0)
                        sig_info["donation_fdr_rejected"] = bool(fdr_res.get("rejected", False))
                        if use_donation_fdr:
                            is_sig = bool(
                                sig_info["donation_fdr_rejected"]
                                and cand_raw_ngram >= score_floor
                                and word_coverage_ok
                                and doublet_rate_ok
                                and segment_consistency_ok
                                and holdout_ok
                                and column_cliff_ok
                            )
                            sig_info["is_statistically_significant"] = is_sig
                            sig_info["is_significant"] = is_sig
                except (OSError, RuntimeError, ValueError, TypeError):
                    pass
            cand["significance"] = sig_info
            cand["is_significant"] = is_sig
            cand["z_score"] = effective_z
            cand["z_crit"] = z_crit_eff
            cand["p_value"] = p_val_eff
            cand["p_adj"] = p_adj_eff
            cand["e_value"] = e_val_eff
            cand["e_value_adj"] = e_val_adj_eff
            cand["piecewise"] = piecewise_res
            cand["min_segment_score"] = piecewise_res["min_segment_score"]
            cand["mean_segment_score"] = piecewise_res["mean_segment_score"]
            cand["segment_score_std"] = piecewise_res["segment_score_std"]
            cand["consistent_segment_ratio"] = piecewise_res["consistent_segment_ratio"]
            cand["best_phase_shift"] = piecewise_res["best_phase_shift"]
            cand["segment_consistency_ok"] = segment_consistency_ok
            cand["holdout"] = holdout_res
            cand["holdout_ok"] = holdout_ok
            cand["mean_holdout_score"] = holdout_res["mean_holdout_score"]
            cand["mean_holdout_z"] = holdout_res["mean_holdout_z"]
            cand["column_sensitivity"] = loco_res
            cand["column_cliff_ok"] = column_cliff_ok
            cand["active_column_ratio"] = loco_res["active_column_ratio"]
            cand["lexical_coverage"] = lex_res
            cand["word_ratio"] = lex_res["word_ratio"]
            cand["aligned_word_ratio"] = lex_res["aligned_word_ratio"]
            cand["distinct_long_words"] = lex_res["distinct_long_words"]
            cand["word_coverage_ok"] = word_coverage_ok
            cand["doublet_rate"] = doublet_rate_val
            cand["doublet_rate_ok"] = doublet_rate_ok

            uni_params: Dict[str, Any] = {}
            uni_fam = "vigenere_periodic"
            m_upper = cand_method.upper()
            if "ATBASH" in m_upper:
                uni_fam = "atbash"
            elif "AFFINE" in m_upper and "HILL" not in m_upper:
                uni_fam = "affine_z29"
            elif "HILL" in m_upper:
                uni_fam = "hill"
                uni_params["dim"] = max(1, cand_period or 2)
                uni_params["affine"] = "AFFINE" in m_upper
            elif cand_fam in ("masc", "spectral_masc"):
                uni_fam = "masc"
            elif cand_fam == "autokey":
                uni_fam = "autokey"
                uni_params["primer_len"] = max(1, cand_period or 1)
            elif cand_fam == "progressive":
                uni_fam = "progressive"
                uni_params["period"] = max(1, cand_period or 1)
            elif cand_fam in ("transposition", "route_2d"):
                uni_fam = "transposition_2d"
                uni_params["route_count"] = max(1, cand_period or 16)
            elif cand_fam == "nonlinear_sbox":
                uni_fam = "sbox_affine_inv"
            elif cand_fam == "running_key":
                uni_fam = "running_key"
                uni_params["corpus_positions"] = max(1, n)
            elif cand_fam == "streams":
                uni_fam = "totient_stream"
            elif cand_fam in ("dict_vigenere", "dict_beaufort", "metal_compound"):
                uni_fam = "dictionary_sweep"
                uni_params["vocab_size"] = 2000
                uni_params["compound_k"] = 2 if cand_fam == "metal_compound" else 1
            else:
                uni_params["period"] = max(1, cand_period or 1)

            uni_info = classify_unicity(uni_fam, max(1, n), **uni_params)
            cand["unicity"] = uni_info
            cand["unicity_status"] = str(uni_info.get("status", "IDENTIFIABLE"))
            if cand.get("is_f_skip"):
                cand.setdefault("interrupter_mode", "CIPHERTEXT_PASSTHROUGH")
            else:
                cand.setdefault("interrupter_mode", norm_interrupter_mode or effective_interrupter_mode)

            if rank_idx == 0:
                _emit_calc(
                    stage="Phase 10: Surrogate Test",
                    module="taxonomy / sprt",
                    formula="Z = (Score - mu_null) / sigma_null; conjunctive rigor gates",
                    inputs={
                        "RawNgram": round(cand_raw_ngram, 4),
                        "Score": round(float(cand.get("score", 0.0)), 4),
                        "null_mean": round(eff_null_mean, 4),
                        "null_std": round(eff_null_std, 4),
                        "z_crit": z_crit_eff,
                    },
                    result=f"Z-Score = {effective_z:+.2f}, p_adj = {p_adj_eff:.4g}, e_adj = {e_val_adj_eff:.2f}",
                    verdict="PASS" if is_sig else "REJECT",
                )
                _emit_calc(
                    stage="Phase 10: Unicity Audit",
                    module="ciphers.unicity",
                    formula="U = H(K) / (log2(29) - H_L)",
                    inputs={"family": uni_fam, "n_symbols": n, "unicity_distance": uni_info.get("unicity_distance")},
                    result=f"Unicity={cand['unicity_status']}, interrupter_mode={cand['interrupter_mode']}",
                    verdict="INFO" if cand["unicity_status"] == "IDENTIFIABLE" else "WARN",
                )
            if emitter:
                emitter.emit_candidate_update(
                    candidate_id=cand.get("candidate_id", f"cand_{rank_idx + 1}"),
                    z_score=effective_z,
                    p_adj=p_adj_eff,
                    is_significant=is_sig,
                )

    # Step 3: Test Canonical Solved Liber Primus Methods (Reference Ground Truth)
    canonical_solved_keys: Set[Tuple[int, ...]] = set()
    if not skip_baseline:
        if _check_cancelled(3, "Canonical Solved Methods"):
            return _attach_deferred_payload({"page_id": page_key, "rune_count": n, "cancelled": True, "top_candidates": [], "winner": None, "calc_steps": calc_steps, "effective_seed": effective_seed, "early_exit": False, "hypothesis_counts": hypothesis_counts, "phase_timings_ms": phase_timings_ms})

        _t0 = time.perf_counter()
        if emitter:
            emitter.emit_phase(3, 10, "Canonical Solved Methods (Reference Ground Truth)", PhaseStatus.STARTED)

        if n >= 2:
            # 1. Direct Gematria Primus transliteration (Identity cipher)
            _register_dec_candidate(
                method="CANONICAL_DIRECT_TRANSLITERATION",
                dec_indices=list(indices),
                key_shifts=[0],
                key_runes="ᚠ",
                key_latin="IDENTITY",
                period=1,
                tier=1,
            )

            # 2. Atbash in F_29: (28 - c) mod 29 (Page 00 "A warning")
            _register_dec_candidate(
                method="CANONICAL_ATBASH_F29",
                dec_indices=[(28 - c) % M for c in indices],
                key_shifts=[],
                key_runes="",
                key_latin="ATBASH",
                period=1,
                tier=1,
            )

            # 3. Atbash + Caesar (+3) in F_29: ((28 - c) + 3) mod 29 (Koan 1)
            _register_dec_candidate(
                method="CANONICAL_ATBASH_SHIFT_3",
                dec_indices=[((28 - c) + 3) % M for c in indices],
                key_shifts=[3],
                key_runes="",
                key_latin="ATBASH+3",
                period=1,
                tier=1,
            )

            # 4. Vigenère DIVINITY with Fehu-skip (Welcome)
            try:
                dec_div_runes = rune_vigenere_decode_f_skip(target_text, key="DIVINITY", skip_indices=WELCOME_F_SKIP_POSITIONS, preserve_separators=False)
                dec_div_idx = clean_runes_to_indices(dec_div_runes)
                if len(dec_div_idx) == n:
                    div_shifts = canonical_key_shifts("DIVINITY")
                    _register_dec_candidate(
                        method="CANONICAL_VIGENERE_DIVINITY_FSKIP",
                        dec_indices=dec_div_idx,
                        key_shifts=div_shifts,
                        key_runes=latin_to_rune("DIVINITY"),
                        key_latin="DIVINITY (F-skip)",
                        period=8,
                        tier=1,
                        extra={"is_f_skip": True, "skip_indices": sorted(WELCOME_F_SKIP_POSITIONS)},
                    )
                    if candidates[-1]["score"] >= -2.50:
                        canonical_solved_keys.add(tuple(div_shifts))
            except (ValueError, KeyError, IndexError):
                pass

            # 5. Vigenère FIRFUMFERENFE with Fehu-skip (Koan 2)
            try:
                dec_firf_runes = rune_vigenere_decode_f_skip(target_text, key="FIRFUMFERENFE", skip_indices=KOAN2_F_SKIP_POSITIONS, preserve_separators=False)
                dec_firf_idx = clean_runes_to_indices(dec_firf_runes)
                if len(dec_firf_idx) == n:
                    firf_shifts = canonical_key_shifts("FIRFUMFERENFE")
                    _register_dec_candidate(
                        method="CANONICAL_VIGENERE_FIRFUMFERENFE_FSKIP",
                        dec_indices=dec_firf_idx,
                        key_shifts=firf_shifts,
                        key_runes=latin_to_rune("FIRFUMFERENFE"),
                        key_latin="FIRFUMFERENFE (F-skip)",
                        period=13,
                        tier=1,
                        extra={"is_f_skip": True, "skip_indices": sorted(KOAN2_F_SKIP_POSITIONS)},
                    )
                    if candidates[-1]["score"] >= -2.50:
                        canonical_solved_keys.add(tuple(firf_shifts))
            except (ValueError, KeyError, IndexError):
                pass

            # 6. Prime Totient Stream Cipher with Fehu-skip (Page 56 / 73 "An end")
            try:
                dec_tot_runes = prime_totient_stream_decode(target_text, offset=0, preserve_separators=False, skip_indices={56})
                dec_tot_idx = clean_runes_to_indices(dec_tot_runes)
                if len(dec_tot_idx) == n:
                    _register_dec_candidate(
                        method="CANONICAL_PRIME_TOTIENT_STREAM_FSKIP",
                        dec_indices=dec_tot_idx,
                        key_shifts=[],
                        key_runes="",
                        key_latin="phi(primes[i]) = primes[i] - 1 (F-skip @ 56)",
                        period=0,
                        tier=1,
                        extra={"is_f_skip": True, "skip_indices": [56]},
                    )
            except (ValueError, KeyError, IndexError):
                pass

            hypothesis_counts["canonical"] += 6

            # Auto-F-skip Viterbi on canonical sliced-page keys ONLY when f_skip=False, interrupter_mode permits, 0 in indices, doublet_rate <= 0.015
            if (norm_interrupter_mode not in ("NONE", "PLAINTEXT_PAUSE")) and (not effective_f_skip) and (0 in indices) and triage.get("consecutive_doubles_rate", 1.0) <= 0.015 and n >= 16:
                for sw in ("DIVINITY", "FIRFUMFERENFE"):
                    sw_shifts = canonical_key_shifts(sw)
                    if tuple(sw_shifts) in canonical_solved_keys:
                        continue
                    hypothesis_counts["f_skip"] += 1
                    dec_sw, skips_sw, _ = viterbi_f_skip_decode(indices, sw_shifts)
                    if score_composite_runes(dec_sw) >= -2.50:
                        _register_dec_candidate(
                            method=f"DICTIONARY_FORWARD_FSKIP_PERIOD_{len(sw_shifts)}",
                            dec_indices=dec_sw,
                            key_shifts=sw_shifts,
                            key_runes=indices_to_runes(sw_shifts),
                            key_latin=f"{sw} (F-skip)",
                            period=len(sw_shifts),
                            tier=1,
                            extra={"is_f_skip": True, "skip_indices": sorted(skips_sw)},
                        )
                        canonical_solved_keys.add(tuple(sw_shifts))

        _emit_calc(
            stage="Phase 3: Canonical Methods",
            module="taxonomy / solved_pages",
            formula="Atbash, Caesar(k), Affine(a,b), Vigenere(known keys), Phi/Prime streams",
            inputs={"candidates": len(candidates), "canonical_keys": len(canonical_solved_keys)},
            result=f"Candidates={len(candidates)}, CanonicalKeys={len(canonical_solved_keys)}, TopScore={max((c['score'] for c in candidates), default=-99.0):.4f}",
            verdict="PASS" if any(c.get("raw_ngram_score", -999.0) >= -2.65 for c in candidates) else "INFO",
        )

        if emitter:
            emitter.emit_phase(3, 10, "Canonical Solved Methods", PhaseStatus.COMPLETED)
        phase_timings_ms["phase_3"] = round((time.perf_counter() - _t0) * 1000.0, 2)
    else:
        phase_timings_ms["phase_3"] = 0.0

    # Phase 3 Early Exit: if not deep and any Phase 3 candidate has raw_ngram_score >= -2.65
    if (not skip_baseline) and (not deep) and any(c.get("raw_ngram_score", -999.0) >= -2.65 for c in candidates):
        _t10 = time.perf_counter()
        p3_dedup = _deduplicate_candidates(candidates)
        p3_dedup.sort(key=lambda x: -x["score"])
        p3_top = p3_dedup[:max(0, top_k)]
        if p3_top:
            if emitter:
                emitter.emit_phase(10, 10, "Surrogate Shuffle Significance Validation", PhaseStatus.STARTED)
            _run_phase10_validation(p3_top)
            if any(c.get("is_significant") for c in p3_top):
                early_exit = True
                phase_timings_ms["phase_10"] = round((time.perf_counter() - _t10) * 1000.0, 2)
                if emitter:
                    for pid, pname in (
                        (4, "Periodic Solvers & Coupled Hill Climbing"),
                        (5, "Fast T-Table Dictionary Matching"),
                        (6, "Beaufort T-Table Dictionary Matching"),
                        (7, "Apple Silicon Metal GPU Compound Key Sweeps"),
                        (8, "Deterministic Stream Sweeps"),
                        (9, "Known-Plaintext Crib Dragging"),
                    ):
                        emitter.emit_phase(pid, 10, pname, PhaseStatus.EARLY_EXIT, message="Phase 3 canonical match validated")
                    emitter.emit_phase(10, 10, "Surrogate Shuffle Significance Validation", PhaseStatus.COMPLETED)
                best_candidate = p3_top[0]
                sig_info_best = best_candidate.get("significance")
                input_digest = f"runes_{n}_{compute_unigram_ic(indices):.4f}"
                params = {
                    "method": best_candidate["method"],
                    "period": best_candidate.get("period", 0),
                    "key": best_candidate.get("key_latin", ""),
                    "score": best_candidate["score"],
                    "z_score": sig_info_best["z_score"] if sig_info_best else 0.0,
                    "p_adj": sig_info_best["p_adj"] if sig_info_best else 1.0,
                }
                _log_canonical(
                    page=page_key,
                    method=best_candidate["method"],
                    parameters=params,
                    input_digest=input_digest,
                    score=best_candidate["score"],
                    passed=bool(sig_info_best and sig_info_best["is_statistically_significant"]),
                    result_preview=best_candidate["plaintext_latin"][:150],
                    interrupter_mode_tag=str(best_candidate.get("interrupter_mode", effective_interrupter_mode)),
                    unicity_status_tag=str(best_candidate.get("unicity_status", "IDENTIFIABLE")),
                )
                tested_words_count = 0
                if (not defer_ledger_writes) and get_tested_words:
                    try:
                        tested_words_count = len(get_tested_words(page=page_key))
                    except (OSError, RuntimeError, ValueError):
                        pass
                return _attach_deferred_payload({
                    "page_id": page_key,
                    "rune_count": n,
                    "triage": triage,
                    "estimated_periods": periods[:5],
                    "top_period": top_period,
                    "top_candidates": p3_top,
                    "crib_drag_hits": [],
                    "winner": best_candidate,
                    "recorded_attempts_count": 0,
                    "total_page_tested_words": tested_words_count,
                    "calc_steps": calc_steps,
                    "cancelled": False,
                    "early_exit": True,
                    "effective_seed": effective_seed,
                    "hypothesis_counts": hypothesis_counts,
                    "phase_timings_ms": phase_timings_ms,
                    "hardware": {
                        "metal_gpu": get_metal_device_info() if is_metal_available() else {"available": False},
                        "neural_engine": {"available": False, "skipped": True},
                    },
                })

    # Step 4: Periodic Solvers on candidate periods (Unicity cap + Sinkov pre-gate applied ONLY here)
    if _check_cancelled(4, "Periodic Solvers & Coupled Hill Climbing"):
        return _attach_deferred_payload({"page_id": page_key, "rune_count": n, "cancelled": True, "top_candidates": candidates[:top_k], "winner": candidates[0] if candidates else None, "calc_steps": calc_steps, "effective_seed": effective_seed, "early_exit": False, "hypothesis_counts": hypothesis_counts, "phase_timings_ms": phase_timings_ms})

    _t0 = time.perf_counter()
    if emitter:
        emitter.emit_phase(4, 10, "Periodic Solvers & Coupled Hill Climbing", PhaseStatus.STARTED)
    num_periods = 12 if deep else 8
    tested_periods = [p[0] for p in periods[:num_periods]] if periods else [1]
    if 1 not in tested_periods:
        tested_periods.append(1)

    m_unicity_cap = max_unconstrained_periodic_key_length(n)
    t_tables_by_period: Dict[int, Any] = {}
    beaufort_periodic_done = 0
    for idx_p, p in enumerate(tested_periods):
        if _check_cancelled(4, "Periodic Solvers & Coupled Hill Climbing"):
            break
        if emitter:
            emitter.emit_phase(4, 10, "Periodic Solvers & Coupled Hill Climbing", PhaseStatus.PROGRESS, completed=idx_p + 1, total=len(tested_periods), message=f"Period m={p}")

        if p == 1 and n >= 4:
            # P2-A.2: Unconditional 29 Caesar + 812 Affine mod 29 via native_score_z29_batch
            hypothesis_counts["canonical"] += 29
            if np is not None:
                idx_np = np.asarray(indices, dtype=np.int64) % M
                shifts_29 = np.arange(M, dtype=np.int64)[:, None]
                c_mat = ((idx_np[None, :] - shifts_29) % M).astype(np.uint8)
                c_scores = None
                if native_score_z29_batch is not None and is_native_available():
                    c_scores = native_score_z29_batch(c_mat.tobytes(), n, M, _UNIGRAM_FLAT, _BIGRAM_FLAT)
                if c_scores is None:
                    c_scores = [score_bigram(c_mat[k].tolist()) for k in range(M)]
                best_k = sorted(range(M), key=lambda k: -c_scores[k])[:3]
                for k_val in best_k:
                    dec = c_mat[k_val].tolist()
                    _register_dec_candidate(
                        method=f"CAESAR_SHIFT_{k_val}",
                        dec_indices=dec,
                        key_shifts=[k_val],
                        key_runes=index_to_rune(k_val),
                        key_latin=f"CAESAR+{k_val}",
                        period=1,
                        tier=1,
                    )
            else:
                k_ex, _ = solve_periodic_bigram_exact(indices, 1)
                dec = [(indices[i] - k_ex[0]) % M for i in range(n)]
                _register_dec_candidate(
                    method=f"CAESAR_SHIFT_{k_ex[0]}",
                    dec_indices=dec,
                    key_shifts=k_ex,
                    key_runes=indices_to_runes(k_ex),
                    key_latin=f"CAESAR+{k_ex[0]}",
                    period=1,
                    tier=1,
                )

            hypothesis_counts["affine"] += 812
            for hit in sweep_affine_mod29(indices)[:3]:
                hit.setdefault("tier", 1)
                hit.setdefault("raw_score", hit.get("score", 0.0))
                _register_candidate(hit)
            continue

        if p > m_unicity_cap:
            continue
        sinkov_ok, _, _ = passes_sinkov_columnar_ioc_gate(indices, p, expected_ioc=CALIBRATED_EXPECTED_IOC)
        if not sinkov_ok:
            continue

        t_table = compute_t_table(indices, p)
        t_tables_by_period[p] = t_table
        sep_key = solve_separable_key(t_table)
        mic_key, _ = align_columns_mic(indices, p)
        exact_key, _ = solve_periodic_bigram_exact(indices, p)
        hc_key, _ = hill_climbing_coupled(indices, p, start_key=exact_key, restarts=2, seed=effective_seed + p)
        hypothesis_counts["periodic_free"] += 4

        for k_type, k_shifts in [
            ("EXACT_BIGRAM", exact_key),
            ("SEPARABLE_UNIGRAM", sep_key),
            ("MIC_GAUGE", mic_key),
            ("HILL_CLIMBING", hc_key),
        ]:
            dec = [(indices[i] - k_shifts[i % p]) % M for i in range(n)]
            _register_dec_candidate(
                method=f"VIGENERE_PERIOD_{p}_{k_type}",
                dec_indices=dec,
                key_shifts=k_shifts,
                key_runes=indices_to_runes(k_shifts),
                key_latin=decode_runes(indices_to_runes(k_shifts)),
                period=p,
                tier=2,
                extra={"cipher_mode": "vigenere"},
            )

        # P2-A.2: Beaufort exact bigram on top-4 periods p >= 2 via (28 - c) % 29 complement
        if beaufort_periodic_done < 4:
            comp_indices = [(28 - c) % M for c in indices]
            k_comp, _ = solve_periodic_bigram_exact(comp_indices, p)
            k_beau = [(28 - x) % M for x in k_comp]
            dec_b = [(k_beau[i % p] - indices[i]) % M for i in range(n)]
            hypothesis_counts["periodic_free"] += 1
            beaufort_periodic_done += 1
            _register_dec_candidate(
                method=f"BEAUFORT_PERIOD_{p}_EXACT_BIGRAM",
                dec_indices=dec_b,
                key_shifts=k_beau,
                key_runes=indices_to_runes(k_beau),
                key_latin=f"{decode_runes(indices_to_runes(k_beau))}_BEAUFORT",
                period=p,
                tier=2,
                extra={"cipher_mode": "beaufort"},
            )

    _emit_calc(
        stage="Phase 4: Periodic Solvers",
        module="taxonomy / hill_climb",
        formula="T-table argmax_k sum(logP) + MIC gauge alignment + coupled hill climb",
        inputs={"periods": tested_periods, "evals": hypothesis_counts["periodic_free"]},
        result=f"Periods={tested_periods}, Evals={hypothesis_counts['periodic_free']}, Candidates={len(candidates)}",
        verdict="INFO",
    )

    if emitter:
        emitter.emit_phase(4, 10, "Periodic Solvers & Coupled Hill Climbing", PhaseStatus.COMPLETED)
    phase_timings_ms["phase_4"] = round((time.perf_counter() - _t0) * 1000.0, 2)

    # Step 5: Vectorized Natural-Length Dictionary Matching + Opt-In F-Skip
    if _check_cancelled(5, "Fast T-Table Dictionary Matching"):
        return _attach_deferred_payload({"page_id": page_key, "rune_count": n, "cancelled": True, "top_candidates": candidates[:top_k], "winner": candidates[0] if candidates else None, "calc_steps": calc_steps, "effective_seed": effective_seed, "early_exit": False, "hypothesis_counts": hypothesis_counts, "phase_timings_ms": phase_timings_ms})

    _t0 = time.perf_counter()
    if emitter:
        emitter.emit_phase(5, 10, "Fast T-Table Dictionary Matching", PhaseStatus.STARTED)

    dict_ledger_batch: List[Dict[str, Any]] = []
    use_rot_eff = bool(include_rotations or deep)
    vig_hits, evals_vig = _score_dictionary_natural_buckets(
        indices,
        include_rotations=use_rot_eff,
        cipher_mode="vigenere",
        use_metal=use_metal,
        top_rerank=48,
        top_emit=6,
    )
    if extended_dict and get_extended_dictionary is not None and generate_all_key_variants is not None:
        ext_words = get_extended_dictionary()
        master_set = set(get_master_dictionary()) if get_master_dictionary is not None else set()
        ext_only = [w for w in ext_words if w not in master_set]
        if ext_only:
            # Score extended words in 50k chunks via length-bucketed T-tables
            raw_t_by_L: Dict[int, Any] = {}
            ext_survivors: List[Dict[str, Any]] = []
            cap_ext_L = min(24, max(16, n // 5))
            for ch_start in range(0, len(ext_only), 50000):
                if _check_cancelled(5, "Fast T-Table Dictionary Matching"):
                    break
                by_L_ext: Dict[int, List[Tuple[str, List[int]]]] = {}
                for w in ext_only[ch_start : ch_start + 50000]:
                    sh = clean_runes_to_indices(latin_to_rune(w))
                    if 1 <= len(sh) <= cap_ext_L:
                        by_L_ext.setdefault(len(sh), []).append((w, sh))
                for L_e, items_e in by_L_ext.items():
                    if L_e not in raw_t_by_L:
                        raw_tbl_e = compute_t_table(indices, L_e)
                        raw_t_by_L[L_e] = [
                            [v / max(1, (n - 1 - c) // L_e + 1) for v in raw_tbl_e[c]]
                            for c in range(L_e)
                        ]
                    norm_e = raw_t_by_L[L_e]
                    if np is not None:
                        tbl_e = np.asarray(norm_e, dtype=np.float64)
                        mat_e = np.asarray([it[1] for it in items_e], dtype=np.int64)
                        sc_e = tbl_e[np.arange(L_e)[None, :], mat_e].mean(axis=1)
                        evals_vig += len(items_e)
                        top_i = int(np.argmax(sc_e))
                        best_sc_e = float(sc_e[top_i])
                    else:
                        evals_vig += len(items_e)
                        top_i = 0
                        best_sc_e = -1e18
                        for idx_e, (_, sh_e) in enumerate(items_e):
                            sc_val = math.fsum(norm_e[c][sh_e[c]] for c in range(L_e)) / float(L_e)
                            if sc_val > best_sc_e:
                                best_sc_e = sc_val
                                top_i = idx_e
                    if best_sc_e >= -3.45:
                        w_best, sh_best = items_e[top_i]
                        dec_e = [(indices[i] - sh_best[i % L_e]) % M for i in range(n)]
                        ext_survivors.append({
                            "period": L_e,
                            "word": w_best,
                            "label": "EXTENDED_FORWARD",
                            "shifts": sh_best,
                            "dec": dec_e,
                            "comp_score": score_composite_runes(dec_e),
                        })
            if ext_survivors:
                ext_survivors.sort(key=lambda x: -x["comp_score"])
                vig_hits = sorted(vig_hits + ext_survivors[:4], key=lambda x: -x["comp_score"])[:6]
    hypothesis_counts["dict_vigenere"] += evals_vig
    for item in vig_hits:
        L = item["period"]
        word_latin = item["word"]
        label = item["label"]
        shifts_L = item["shifts"]
        method_name = f"DICTIONARY_{label}_PERIOD_{L}"
        key_display = f"{word_latin}_{label}" if word_latin else decode_runes(indices_to_runes(shifts_L))
        _register_dec_candidate(
            method=method_name,
            dec_indices=item["dec"],
            key_shifts=shifts_L,
            key_runes=indices_to_runes(shifts_L),
            key_latin=key_display,
            period=L,
            tier=1,
            extra={"cipher_mode": "vigenere"},
        )
        if word_latin:
            dict_ledger_batch.append({
                "page": page_key,
                "word": word_latin,
                "method": method_name,
                "score": candidates[-1]["score"],
                "passed": False,
                "result_preview": key_display,
            })

    # Opt-in F-skip periodic & dictionary search when f_skip=True and ciphertext contains Fehu ('ᚠ' == 0)
    if effective_f_skip and 0 in indices and n >= 16:
        buckets = _get_master_key_buckets()
        variant_by_shifts: Dict[Tuple[int, ...], Tuple[str, str]] = {}
        for L_b in range(3, 16):
            b_data = buckets.get(L_b)
            if not b_data:
                continue
            for w_b, lbl_b, sh_b in b_data["meta"]:
                if sh_b not in variant_by_shifts:
                    variant_by_shifts[sh_b] = (w_b, lbl_b)

        seen_fskip_keys: Set[Tuple[int, ...]] = set(canonical_solved_keys)
        # 5b-1: Unconstrained F-skip periodic search (periods 3..min(13, m_unicity_cap)) + dictionary promotion
        max_fs_p = min(13, max(1, m_unicity_cap))
        for p in range(3, max_fs_p + 1):
            if _check_cancelled(5, "Fast T-Table Dictionary Matching"):
                break
            if n < max(24, 3 * p):
                continue
            hypothesis_counts["f_skip"] += 1
            fs_key, fs_dec, fs_skips, _ = solve_f_skip_periodic_exact(indices, p)
            k_tup = tuple(fs_key)
            if k_tup in seen_fskip_keys:
                continue
            seen_fskip_keys.add(k_tup)
            if k_tup in variant_by_shifts:
                word_latin, label = variant_by_shifts[k_tup]
                _register_dec_candidate(
                    method=f"DICTIONARY_{label}_FSKIP_PERIOD_{p}",
                    dec_indices=fs_dec,
                    key_shifts=fs_key,
                    key_runes=indices_to_runes(fs_key),
                    key_latin=f"{word_latin} (F-skip)",
                    period=p,
                    tier=1,
                    extra={"is_f_skip": True, "skip_indices": sorted(fs_skips)},
                )
            else:
                _register_dec_candidate(
                    method=f"VIGENERE_FSKIP_PERIOD_{p}_EXACT_BIGRAM",
                    dec_indices=fs_dec,
                    key_shifts=fs_key,
                    key_runes=indices_to_runes(fs_key),
                    key_latin=f"{decode_runes(indices_to_runes(fs_key))} (F-skip)",
                    period=p,
                    tier=2,
                    extra={"is_f_skip": True, "skip_indices": sorted(fs_skips)},
                )

        # 5b-2: Lightweight sacred dictionary F-skip check via Viterbi decoder (deduplicated, keep top-2)
        sacred_raw = list(SACRED_CANONICAL_WORDS) if SACRED_CANONICAL_WORDS else list(CANONICAL_CRIBS)
        sacred_dedup = dedupe_words_by_runes(sacred_raw) if dedupe_words_by_runes is not None else sacred_raw
        sacred_pool = sacred_dedup[: (600 if deep else 250)]
        sacred_fs_hits: List[Tuple[float, int, str, List[int], List[int], Set[int]]] = []
        for sw in sacred_pool:
            if _check_cancelled(5, "Fast T-Table Dictionary Matching"):
                break
            base_vars = (
                generate_all_key_variants(sw, include_rotations=False, exclude_variant_beaufort=True)
                if generate_all_key_variants is not None
                else [{"label": "FORWARD", "shifts": canonical_key_shifts(sw)}]
            )
            for bv in base_vars:
                sw_shifts = list(bv["shifts"])
                p_sw = len(sw_shifts)
                k_tup = tuple(sw_shifts)
                if not (3 <= p_sw <= 15) or k_tup in seen_fskip_keys:
                    continue
                seen_fskip_keys.add(k_tup)
                hypothesis_counts["f_skip"] += 1
                dec_sw, skips_sw, _ = viterbi_f_skip_decode(indices, sw_shifts)
                sc_sw = score_composite_runes(dec_sw)
                if sc_sw >= -3.35:
                    lbl_sw = f"{sw} ({bv['label']}, F-skip)" if bv["label"] != "FORWARD" else f"{sw} (F-skip)"
                    sacred_fs_hits.append((sc_sw, p_sw, lbl_sw, sw_shifts, dec_sw, skips_sw))
        sacred_fs_hits.sort(key=lambda x: -x[0])
        for _, p_sw, sw_lbl, sw_shifts, dec_sw, skips_sw in sacred_fs_hits[:2]:
            _register_dec_candidate(
                method=f"DICTIONARY_FORWARD_FSKIP_PERIOD_{p_sw}",
                dec_indices=dec_sw,
                key_shifts=sw_shifts,
                key_runes=indices_to_runes(sw_shifts),
                key_latin=sw_lbl,
                period=p_sw,
                tier=1,
                extra={"is_f_skip": True, "skip_indices": sorted(skips_sw)},
            )

    _emit_calc(
        stage="Phase 5: Vigenere Dictionary",
        module="taxonomy / lexicon",
        formula="P_i = (C_i - K_{i mod L}) mod 29; T-table bucketing by word length L",
        inputs={"evals": hypothesis_counts["dict_vigenere"], "hits": len(vig_hits), "rotations": use_rot_eff},
        result=f"Evals={hypothesis_counts['dict_vigenere']}, TopHits={len(vig_hits)}, Rotations={use_rot_eff}",
        verdict="INFO",
    )

    if emitter:
        emitter.emit_phase(5, 10, "Fast T-Table Dictionary Matching", PhaseStatus.COMPLETED)
    phase_timings_ms["phase_5"] = round((time.perf_counter() - _t0) * 1000.0, 2)

    # Step 6: Beaufort Dictionary Matching via Natural-Length Bucketing
    if _check_cancelled(6, "Beaufort T-Table Dictionary Matching"):
        return _attach_deferred_payload({"page_id": page_key, "rune_count": n, "cancelled": True, "top_candidates": candidates[:top_k], "winner": candidates[0] if candidates else None, "calc_steps": calc_steps, "effective_seed": effective_seed, "early_exit": False, "hypothesis_counts": hypothesis_counts, "phase_timings_ms": phase_timings_ms})

    _t0 = time.perf_counter()
    if emitter:
        emitter.emit_phase(6, 10, "Beaufort T-Table Dictionary Matching", PhaseStatus.STARTED)
    if compute_beaufort_t_table is not None:
        beau_hits, evals_beau = _score_dictionary_natural_buckets(
            indices,
            include_rotations=use_rot_eff,
            cipher_mode="beaufort",
            use_metal=use_metal,
            top_rerank=48,
            top_emit=4,
        )
        hypothesis_counts["dict_beaufort"] += evals_beau
        for item in beau_hits:
            L = item["period"]
            word_latin = item["word"]
            label = item["label"]
            shifts_L = item["shifts"]
            method_name = f"BEAUFORT_{label}_PERIOD_{L}"
            key_display = f"{word_latin}_BEAUFORT_{label}" if word_latin else decode_runes(indices_to_runes(shifts_L))
            _register_dec_candidate(
                method=method_name,
                dec_indices=item["dec"],
                key_shifts=shifts_L,
                key_runes=indices_to_runes(shifts_L),
                key_latin=key_display,
                period=L,
                tier=1,
                extra={"cipher_mode": "beaufort"},
            )
            if word_latin:
                dict_ledger_batch.append({
                    "page": page_key,
                    "word": word_latin,
                    "method": method_name,
                    "score": candidates[-1]["score"],
                    "passed": False,
                    "result_preview": key_display,
                })

    _record_attempts(dict_ledger_batch)

    _emit_calc(
        stage="Phase 6: Beaufort Dictionary",
        module="taxonomy / lexicon",
        formula="P_i = (K_{i mod L} - C_i) mod 29; Beaufort T-table bucketing",
        inputs={"evals": hypothesis_counts["dict_beaufort"], "enabled": compute_beaufort_t_table is not None},
        result=f"Evals={hypothesis_counts['dict_beaufort']}, Enabled={compute_beaufort_t_table is not None}",
        verdict="INFO",
    )

    if emitter:
        emitter.emit_phase(6, 10, "Beaufort T-Table Dictionary Matching", PhaseStatus.COMPLETED)
    phase_timings_ms["phase_6"] = round((time.perf_counter() - _t0) * 1000.0, 2)

    # Step 7: Apple Silicon Metal GPU / Vectorized NumPy Compound Key Sweeps (w1 + w2)
    if _check_cancelled(7, "Apple Silicon Metal GPU Compound Key Sweeps"):
        return _attach_deferred_payload({"page_id": page_key, "rune_count": n, "cancelled": True, "top_candidates": candidates[:top_k], "winner": candidates[0] if candidates else None, "calc_steps": calc_steps, "effective_seed": effective_seed, "early_exit": False, "hypothesis_counts": hypothesis_counts, "phase_timings_ms": phase_timings_ms})

    _t0 = time.perf_counter()
    if emitter:
        emitter.emit_phase(7, 10, "Apple Silicon Metal GPU Compound Key Sweeps", PhaseStatus.STARTED)
    compound_ran = False
    if (compound or deep) and n >= 4:
        try:
            dict_words = (
                get_master_dictionary()
                if get_master_dictionary
                else (SACRED_CANONICAL_WORDS or [])
            )
            if dedupe_words_by_runes is not None:
                dict_words = dedupe_words_by_runes(dict_words)
            use_gpu = bool(use_metal and metal_sweep_2words is not None and is_metal_available())
            compound_cap = 900 if (deep and use_gpu) else 600
            sweep_words_all: List[Tuple[str, List[int]]] = []
            for w in dict_words[:compound_cap]:
                r_shifts = [INDEX_BY_RUNE[c] for c in latin_to_rune(w) if c in INDEX_BY_RUNE]
                if r_shifts:
                    sweep_words_all.append((w, r_shifts))

            comp_threshold = max(-3.25, null_mean + 3.5 * null_std)
            comp_ledger_batch: List[Dict[str, Any]] = []

            for p in tested_periods:
                if p < 2 or _check_cancelled(7, "Apple Silicon Metal GPU Compound Key Sweeps"):
                    continue
                words_lt_p = [(w, sh) for w, sh in sweep_words_all if len(sh) < p]
                if not words_lt_p:
                    continue

                raw_t = t_tables_by_period.get(p) or compute_t_table(indices, p)
                norm_t = [[v / max(1, (n - 1 - c) // p + 1) for v in raw_t[c]] for c in range(p)]

                modes_to_sweep: List[Tuple[str, List[List[float]]]] = [("vigenere", norm_t)]
                if compute_beaufort_t_table is not None:
                    # compute_beaufort_t_table already normalizes each column by column length
                    norm_b = compute_beaufort_t_table(indices, p, RUNIC_UNIGRAM_LOGP)
                    modes_to_sweep.append(("beaufort", norm_b))
                # Under Z_29 add: P = (C + K) mod 29 <=> T_add[col][k] = T_sub[col][(-k) mod 29]
                norm_add = [[norm_t[c][(-k) % M] for k in range(M)] for c in range(p)]
                modes_to_sweep.append(("add", norm_add))

                for c_mode, tbl_norm in modes_to_sweep:
                    if _check_cancelled(7, "Apple Silicon Metal GPU Compound Key Sweeps"):
                        break
                    comp_hits: List[Tuple[str, str, float]] = []
                    if use_gpu and metal_sweep_2words is not None:
                        raw_hits = metal_sweep_2words(
                            tbl_norm, words_lt_p, p, threshold=comp_threshold, max_hits=200
                        )
                        len_by_w = {w: len(sh) for w, sh in words_lt_p}
                        comp_hits = [
                            (w1, w2, sc)
                            for w1, w2, sc in raw_hits
                            if w1 != w2 and len_by_w.get(w1, 0) + len_by_w.get(w2, 0) == p
                        ]
                        hypothesis_counts["metal_compound"] += max(0, len(words_lt_p) * (len(words_lt_p) - 1))
                    else:
                        by_len: Dict[int, List[Tuple[str, List[int]]]] = {}
                        for w, sh in words_lt_p:
                            by_len.setdefault(len(sh), []).append((w, sh))
                        if np is not None:
                            tbl_np = np.asarray(tbl_norm, dtype=np.float64)
                            for l1, grp1 in by_len.items():
                                if _check_cancelled(7, "Apple Silicon Metal GPU Compound Key Sweeps"):
                                    break
                                l2 = p - l1
                                grp2 = by_len.get(l2)
                                if not grp2:
                                    continue
                                m1 = np.asarray([g[1] for g in grp1], dtype=np.int64)
                                m2 = np.asarray([g[1] for g in grp2], dtype=np.int64)
                                sc1 = tbl_np[np.arange(l1)[None, :], m1].sum(axis=1)
                                sc2 = tbl_np[(l1 + np.arange(l2))[None, :], m2].sum(axis=1)
                                tot = (sc1[:, None] + sc2[None, :]) / float(p)
                                hypothesis_counts["metal_compound"] += len(grp1) * len(grp2)
                                mask = np.argwhere(tot >= comp_threshold)
                                for i1, i2 in mask:
                                    w1_hit = grp1[int(i1)][0]
                                    w2_hit = grp2[int(i2)][0]
                                    if w1_hit != w2_hit:
                                        comp_hits.append((w1_hit, w2_hit, round(float(tot[i1, i2]), 4)))
                        else:
                            for l1, grp1 in by_len.items():
                                if _check_cancelled(7, "Apple Silicon Metal GPU Compound Key Sweeps"):
                                    break
                                l2 = p - l1
                                grp2 = by_len.get(l2)
                                if not grp2:
                                    continue
                                sc1_py = [(w1, math.fsum(tbl_norm[c][sh1[c]] for c in range(l1))) for w1, sh1 in grp1]
                                sc2_py = [(w2, math.fsum(tbl_norm[l1 + c][sh2[c]] for c in range(l2))) for w2, sh2 in grp2]
                                hypothesis_counts["metal_compound"] += len(grp1) * len(grp2)
                                for w1_hit, s1 in sc1_py:
                                    for w2_hit, s2 in sc2_py:
                                        if w1_hit != w2_hit:
                                            avg = (s1 + s2) / float(p)
                                            if avg >= comp_threshold:
                                                comp_hits.append((w1_hit, w2_hit, round(avg, 4)))
                        comp_hits.sort(key=lambda x: -x[2])

                    sh_by_w = dict(words_lt_p)
                    for w1, w2, _ in comp_hits[:3]:
                        comb_shifts = sh_by_w[w1] + sh_by_w[w2]
                        if c_mode == "beaufort":
                            dec = [(comb_shifts[i % p] - indices[i]) % M for i in range(n)]
                            comp_display = f"{w1}_{w2}_BEAUFORT_COMPOUND"
                            method_name = f"METAL_COMPOUND_2WORD_BEAUFORT_PERIOD_{p}"
                        elif c_mode == "add":
                            dec = [(indices[i] + comb_shifts[i % p]) % M for i in range(n)]
                            comp_display = f"{w1}_{w2}_ADD_COMPOUND"
                            method_name = f"METAL_COMPOUND_2WORD_ADD_PERIOD_{p}"
                        else:
                            dec = [(indices[i] - comb_shifts[i % p]) % M for i in range(n)]
                            comp_display = f"{w1}_{w2}_COMPOUND"
                            method_name = f"METAL_COMPOUND_2WORD_PERIOD_{p}"
                        _register_dec_candidate(
                            method=method_name,
                            dec_indices=dec,
                            key_shifts=comb_shifts,
                            key_runes=indices_to_runes(comb_shifts),
                            key_latin=comp_display,
                            period=p,
                            tier=1,
                            extra={
                                "accelerator": "METAL_GPU" if use_gpu else "NUMPY_CPU",
                                "cipher_mode": c_mode,
                            },
                        )
                        comp_ledger_batch.append({
                            "page": page_key,
                            "word": f"{w1}_{w2}",
                            "method": method_name,
                            "score": candidates[-1]["score"],
                            "passed": False,
                            "result_preview": comp_display,
                        })

            _record_attempts(comp_ledger_batch)
            compound_ran = True
        except (RuntimeError, ValueError, TypeError, OSError):
            pass

    if compound_ran:
        _emit_calc(
            stage="Phase 7: Compound Key Sweeps",
            module="metal_accel / numpy",
            formula="K = w1 || w2 (len=p); Vigenere/Beaufort/Add over top periods",
            inputs={"evals": hypothesis_counts["metal_compound"]},
            result=f"Swept {hypothesis_counts['metal_compound']} 2-word compound keys",
            verdict="INFO",
        )

    if emitter:
        if compound_ran:
            emitter.emit_phase(7, 10, "Apple Silicon Metal GPU Compound Key Sweeps", PhaseStatus.COMPLETED)
        else:
            emitter.emit_phase(7, 10, "Apple Silicon Metal GPU Compound Key Sweeps", PhaseStatus.SKIPPED, message="Compound/deep mode not enabled")
    phase_timings_ms["phase_7"] = round((time.perf_counter() - _t0) * 1000.0, 2)

    # Step 8: Deterministic stream sweeps
    if _check_cancelled(8, "Deterministic Stream Sweeps"):
        return _attach_deferred_payload({"page_id": page_key, "rune_count": n, "cancelled": True, "top_candidates": candidates[:top_k], "winner": candidates[0] if candidates else None, "calc_steps": calc_steps, "effective_seed": effective_seed, "early_exit": False, "hypothesis_counts": hypothesis_counts, "phase_timings_ms": phase_timings_ms})

    _t0 = time.perf_counter()
    if emitter:
        emitter.emit_phase(8, 10, "Deterministic Stream Sweeps (Totients, Primes, Fibonacci)", PhaseStatus.STARTED)
    stream_max_off = 20000 if deep else 4000
    stream_hits = sweep_deterministic_streams(indices, max_offset=stream_max_off, f_skip=effective_f_skip, cancel_event=cancel_event)
    hypothesis_counts["streams"] += stream_max_off * 3
    for hit in stream_hits[:5]:
        hit.setdefault("tier", 1)
        hit.setdefault("raw_score", hit.get("score", 0.0))
        _register_candidate(hit)
    _emit_calc(
        stage="Phase 8: Deterministic Streams",
        module="taxonomy / streams",
        formula="P_i = (C_i - S_{i+off}) mod 29; S in {totient, prime, fibonacci}",
        inputs={"max_offset": stream_max_off, "evals": hypothesis_counts["streams"], "hits": len(stream_hits)},
        result=f"Evals={hypothesis_counts['streams']} (max_off={stream_max_off}), Hits={len(stream_hits)}",
        verdict="INFO",
    )

    if emitter:
        emitter.emit_phase(8, 10, "Deterministic Stream Sweeps", PhaseStatus.COMPLETED)
    phase_timings_ms["phase_8"] = round((time.perf_counter() - _t0) * 1000.0, 2)

    # Step 9: Crib dragging & Promotion + Deep / Extended Solvers (9b)
    if _check_cancelled(9, "Known-Plaintext Crib Dragging"):
        return _attach_deferred_payload({"page_id": page_key, "rune_count": n, "cancelled": True, "top_candidates": candidates[:top_k], "winner": candidates[0] if candidates else None, "calc_steps": calc_steps, "effective_seed": effective_seed, "early_exit": False, "hypothesis_counts": hypothesis_counts, "phase_timings_ms": phase_timings_ms})

    _t0 = time.perf_counter()
    if emitter:
        emitter.emit_phase(9, 10, "Known-Plaintext Crib Dragging & Berlekamp-Massey", PhaseStatus.STARTED)
    raw_crib_hits: List[dict] = []
    limit = crib_limit if crib_limit is not None else (60 if deep else 30)
    crib_modes: Tuple[str, ...] = ("sub", "beaufort", "add")
    word_bounds_9 = _extract_word_boundaries(target_text, n)
    word_token_spans_9: Optional[List[Tuple[int, int]]] = None
    target_rune_lengths_9: Optional[Set[int]] = None
    if word_bounds_9:
        splits_9 = [0] + word_bounds_9 + [n]
        word_token_spans_9 = [(a, b - a) for a, b in zip(splits_9[:-1], splits_9[1:]) if b > a]
        target_rune_lengths_9 = {tok_len for _, tok_len in word_token_spans_9 if tok_len >= 4} or None

    crib_plan_items: List[Tuple[str, Tuple[str, ...]]] = []
    crib_tier = "TIER_1_MASTER"
    crib_remaining = 0
    crib_exhausted = False
    if limit > 0:
        if get_rotated_crib_plan is not None:
            plan = get_rotated_crib_plan(
                page_id=page_key,
                limit=limit,
                randomize=randomize,
                seed=effective_seed if randomize else seed,
                filter_tested=not force_retest_cribs,
                modes=crib_modes,
                min_rune_len=4,
                target_rune_lengths=target_rune_lengths_9,
                include_tier2b=include_tier2b,
                allow_exhausted_fallback=False,
            )
            crib_plan_items = plan["items"]
            crib_tier = plan["active_tier"]
            crib_remaining = plan["remaining_in_tier"]
            crib_exhausted = bool(plan["exhausted"])
        elif get_rotated_vocabulary is not None:
            crib_words = get_rotated_vocabulary(
                page_id=page_key,
                limit=limit,
                randomize=randomize,
                seed=effective_seed if randomize else seed,
                filter_tested=not force_retest_cribs,
            )
            crib_plan_items = [(w, crib_modes) for w in crib_words]
        else:
            fallback_w = (
                SACRED_CANONICAL_WORDS[:limit]
                if SACRED_CANONICAL_WORDS
                else CANONICAL_CRIBS[:8]
            )
            crib_plan_items = [(w, crib_modes) for w in fallback_w]

    _emit_calc(
        stage="Phase 9: Crib Dragging",
        module="taxonomy / lexicon",
        formula="K_sub=(C-P) mod 29; K_beau=(C+P) mod 29; K_add=(P-C) mod 29",
        inputs={
            "tier": crib_tier,
            "batch": len(crib_plan_items),
            "remaining": crib_remaining,
            "aligned": bool(aligned_cribs and word_token_spans_9),
        },
        result=f"Tier={crib_tier}, Cribs={len(crib_plan_items)}, Remaining~{crib_remaining}",
        verdict="INFO",
    )

    def _rank_crib_hit(h: dict) -> float:
        s = 0.0
        if h.get("bank_match"):
            s += 100.0
        if h.get("is_lexicon_word"):
            s += 50.0
        if h.get("algebraic_order") is not None:
            s += 25.0 - h.get("algebraic_order", 0) * 3.0
        c_len = len(h.get("implied_key_indices", []))
        lc = h.get("linear_complexity", 99)
        ratio = lc / max(1, c_len)
        s += (1.0 - ratio) * 15.0 + min(5.0, c_len)
        return s

    attempts_to_record: List[Dict[str, Any]] = []
    total_cribs = len(crib_plan_items)
    for c_idx, (crib, item_modes) in enumerate(crib_plan_items):
        if _check_cancelled(9, "Known-Plaintext Crib Dragging"):
            break
        if emitter:
            emitter.emit_phase(9, 10, "Known-Plaintext Crib Dragging & Berlekamp-Massey", PhaseStatus.PROGRESS, completed=c_idx + 1, total=total_cribs, message=f"Dragging crib: {crib}")
        hypothesis_counts["crib_lfsr"] += len(item_modes)
        hits = drag_crib(
            indices,
            crib,
            modes=item_modes,
            word_token_spans=word_token_spans_9,
            aligned_only=aligned_cribs,
        )
        if hits:
            raw_crib_hits.extend(hits)
        hits_by_mode: Dict[str, List[dict]] = {}
        for h in hits:
            hits_by_mode.setdefault(str(h.get("cipher_mode", "sub")), []).append(h)

        for m_drag in item_modes:
            m_hits = hits_by_mode.get(m_drag, [])
            if m_hits:
                best_h = max(m_hits, key=_rank_crib_hit)
                score_val = _rank_crib_hit(best_h)
                is_hit = bool(best_h.get("bank_match") or best_h.get("is_lexicon_word"))
                preview = best_h.get("implied_key_runes", "")
            else:
                score_val = -10.0
                is_hit = False
                preview = ""

            attempts_to_record.append({
                "page": page_key,
                "word": crib,
                "method": f"CRIB_DRAG_{m_drag.upper()}",
                "parameters": {"word": crib, "cipher_mode": m_drag},
                "score": score_val,
                "passed": is_hit,
                "result_preview": preview,
            })

    _record_attempts(attempts_to_record, sync_vector=False)

    raw_crib_hits.sort(key=_rank_crib_hit, reverse=True)
    crib_hits: List[dict] = []
    for h in raw_crib_hits:
        c_w = h.get("crib", "")
        c_count = sum(1 for x in crib_hits if x.get("crib") == c_w)
        if c_count < 2:
            crib_hits.append(h)
        if len(crib_hits) >= 10:
            break

    # Promote HASH_BANK, LEXICON_INDEX, and Berlekamp-Massey LFSR crib_drag hits into Tier 1 candidates
    if crib_hits and n >= 4:
        promoted_keys: Set[Tuple[str, str, Tuple[int, ...]]] = set()
        for h in crib_hits[:5]:
            pos = int(h.get("position", 0))
            h_mode = str(h.get("cipher_mode", "sub"))
            mode_tag = f"_{h_mode.upper()}" if h_mode != "sub" else ""
            imp_k = list(h.get("implied_key_indices") or [])
            bank_m = h.get("bank_match")
            if bank_m and "_OFFSET_" in str(bank_m):
                try:
                    s_name, off_str = str(bank_m).rsplit("_OFFSET_", 1)
                    off_val = int(off_str) - pos
                    if off_val >= 0:
                        streams_bank = _get_deterministic_streams(off_val + n + 5)
                        st_seq = streams_bank.get(s_name)
                        if st_seq and len(st_seq) >= off_val + n:
                            dec_b = _decrypt_with_mode(indices, st_seq[off_val : off_val + n], h_mode)
                            _register_dec_candidate(
                                method=f"CRIB_HASH_BANK{mode_tag}_{s_name}",
                                dec_indices=dec_b,
                                key_shifts=[],
                                key_runes="",
                                key_latin=f"{s_name}@{off_val} ({h_mode})",
                                period=0,
                                tier=1,
                                extra={"cipher_mode": h_mode},
                            )
                except (ValueError, IndexError):
                    pass

            if h.get("is_lexicon_word") and len(imp_k) >= 3:
                p_imp = len(imp_k)
                rot = (p_imp - (pos % p_imp)) % p_imp
                aligned_k = imp_k[rot:] + imp_k[:rot]
                sig_k = ("LEX", h_mode, tuple(aligned_k))
                if sig_k not in promoted_keys:
                    promoted_keys.add(sig_k)
                    dec_l = _decrypt_with_mode(indices, aligned_k, h_mode)
                    _register_dec_candidate(
                        method=f"CRIB_LEXICON{mode_tag}_PERIOD_{p_imp}",
                        dec_indices=dec_l,
                        key_shifts=aligned_k,
                        key_runes=indices_to_runes(aligned_k),
                        key_latin=f"{decode_runes(indices_to_runes(aligned_k))} ({h_mode})",
                        period=p_imp,
                        tier=1,
                        extra={"cipher_mode": h_mode},
                    )

            lc_val = int(h.get("linear_complexity", 99))
            if lc_val >= 1 and lc_val <= (len(imp_k) // 2) and len(imp_k) >= 6:
                _, conn_poly = berlekamp_massey_gf29(imp_k)
                if len(conn_poly) - 1 == lc_val:
                    full_lfsr = _extend_lfsr_bidirectional_gf29(imp_k, conn_poly, pos, n)
                    if full_lfsr is not None:
                        sig_k = ("LFSR", h_mode, tuple(full_lfsr[:min(16, n)]))
                        if sig_k not in promoted_keys:
                            promoted_keys.add(sig_k)
                            dec_lf = _decrypt_with_mode(indices, full_lfsr, h_mode)
                            _register_dec_candidate(
                                method=f"CRIB_LFSR{mode_tag}_LC_{lc_val}",
                                dec_indices=dec_lf,
                                key_shifts=full_lfsr[:min(16, n)],
                                key_runes="",
                                key_latin=f"LFSR(LC={lc_val}, {h_mode})",
                                period=0,
                                tier=1,
                                extra={"cipher_mode": h_mode},
                            )

    if emitter:
        if crib_exhausted and not crib_plan_items:
            emitter.emit_phase(9, 10, "Known-Plaintext Crib Dragging & Berlekamp-Massey", PhaseStatus.SKIPPED, message="All Tier 1-2 cribs exhausted for active modes")
        else:
            emitter.emit_phase(9, 10, "Known-Plaintext Crib Dragging & Berlekamp-Massey", PhaseStatus.COMPLETED)
    phase_timings_ms["phase_9"] = round((time.perf_counter() - _t0) * 1000.0, 2)

    # Step 9b: Cross-page running keys & extended solvers (Autokey, Transposition, MASC, Progressive)
    _t9b = time.perf_counter()
    if n >= 6:
        word_bounds_9b = _extract_word_boundaries(target_text, n)
        sacred_raw_9b = list(SACRED_CANONICAL_WORDS) if SACRED_CANONICAL_WORDS else list(CANONICAL_CRIBS)
        sacred_list = dedupe_words_by_runes(sacred_raw_9b) if dedupe_words_by_runes is not None else sacred_raw_9b

        if deep:
            for idx_pt, solved_pt in enumerate(SOLVED_LP_PLAINTEXTS):
                if _check_cancelled(9, "Deep Running Key Scan"):
                    break
                s_runes = latin_to_rune(solved_pt)
                rk_hits = cross_page_running_key_scan(
                    indices, s_runes, source_name=f"SOLVED_PAGE_{idx_pt}", use_metal=use_metal
                )
                hypothesis_counts["running_key"] += max(1, len(clean_runes_to_indices(s_runes)) - n + 1) * 3
                for hit in rk_hits[:3]:
                    hit.setdefault("tier", 1)
                    hit.setdefault("raw_score", hit.get("score", 0.0))
                    _register_candidate(hit)

        if sweep_autokey_z29 is not None:
            primers = sacred_list[:750] if deep else sacred_list[:250]
            hypothesis_counts["autokey"] += len(primers) * 6
            ak_im = norm_interrupter_mode or effective_interrupter_mode
            ak_hits = sweep_autokey_z29(
                indices,
                primers,
                score_composite_runes,
                modes=("sub", "add", "beaufort"),
                interrupter_mode=ak_im,
                cancel_event=cancel_event,
            )
            for hit in ak_hits[:4]:
                if hit.get("score", -999.0) >= -3.35:
                    dec_ak = hit["dec_indices"]
                    sh_ak = hit.get("key_shifts", [])
                    _register_dec_candidate(
                        method=hit["method"],
                        dec_indices=dec_ak,
                        key_shifts=sh_ak,
                        key_runes=indices_to_runes(sh_ak) if sh_ak else "",
                        key_latin=f"{hit.get('primer', '')}_{hit.get('mode', 'sub')}",
                        period=len(sh_ak),
                        tier=1,
                        extra={"interrupter_mode": str(hit.get("interrupter_mode", ak_im))},
                    )

        if sweep_transposition_z29 is not None and (
            triage.get("classification") == "TRANSPOSITION_LAYER" or deep
        ):
            tr_words = sacred_list[:750] if deep else sacred_list[:250]
            hypothesis_counts["transposition"] += len(tr_words) + 5040
            tr_hits = sweep_transposition_z29(
                indices, tr_words, score_composite_runes, word_bounds=word_bounds_9b, cancel_event=cancel_event
            )
            for hit in tr_hits[:4]:
                if hit.get("score", -999.0) >= -3.35:
                    _register_dec_candidate(
                        method=hit["method"],
                        dec_indices=hit["dec_indices"],
                        key_shifts=[],
                        key_runes="",
                        key_latin=str(hit.get("key_latin", "")),
                        period=int(hit.get("period", 0)),
                        tier=1,
                    )

        best_so_far = max((c.get("score", -999.0) for c in candidates), default=-999.0)
        if solve_masc_z29 is not None and (
            triage.get("classification") == "MONOALPHABETIC_SUBSTITUTION"
            or (deep and best_so_far < -2.65)
        ):
            kw_list = sacred_list[:750] if deep else sacred_list[:250]
            hypothesis_counts["masc"] += len(kw_list) + 6
            masc_hits = solve_masc_z29(
                indices,
                kw_list,
                RUNIC_UNIGRAM_LOGP,
                RUNIC_BIGRAM_LOGP,
                trigram_logp=RUNIC_TRIGRAM_LOGP,
                score_fn=score_composite_runes,
                restarts=6 if deep else 3,
                steps=2500 if deep else 1200,
                seed=effective_seed,
                cancel_event=cancel_event,
            )
            for hit in masc_hits[:3]:
                if hit.get("score", -999.0) >= -3.35:
                    sh_m = hit.get("key_shifts", [])
                    _register_dec_candidate(
                        method=hit["method"],
                        dec_indices=hit["dec_indices"],
                        key_shifts=sh_m,
                        key_runes="",
                        key_latin=str(hit.get("key_latin", "MASC")),
                        period=0,
                        tier=int(hit.get("tier", 1)),
                    )

        if sweep_progressive_and_word_reset_z29 is not None:
            pw_words = sacred_list[:750] if deep else sacred_list[:250]
            hypothesis_counts["progressive"] += len(pw_words) * 2 + 56
            pw_hits = sweep_progressive_and_word_reset_z29(
                indices, pw_words, word_bounds_9b, score_composite_runes, cancel_event=cancel_event
            )
            for hit in pw_hits[:4]:
                if hit.get("score", -999.0) >= -3.35:
                    sh_pw = hit.get("key_shifts", [])
                    _register_dec_candidate(
                        method=hit["method"],
                        dec_indices=hit["dec_indices"],
                        key_shifts=sh_pw,
                        key_runes=indices_to_runes(sh_pw) if sh_pw else "",
                        key_latin=str(hit.get("key_latin", "")),
                        period=int(hit.get("period", 0)),
                        tier=1,
                        extra={"cipher_mode": hit.get("cipher_mode", "vigenere")},
                    )

        # Opt-in & --deep extended solvers (Wave 1-3): lazy-loaded with bounded runtime budgets
        if anti_repeat or effective_f_skip:
            from ciphers.skip_beam import decode_skip_aware_beam, unified_fst_sweep

            key_seeds: List[Tuple[str, List[int]]] = [
                ("DIVINITY", clean_runes_to_indices(latin_to_rune("DIVINITY"))),
                ("FIRFUMFERENFE", clean_runes_to_indices(latin_to_rune("FIRFUMFERENFE"))),
            ]

            for c_existing in sorted(candidates, key=_phase9b_sort_key)[:5]:
                ks = c_existing.get("key_shifts") or []
                if isinstance(ks, (list, tuple)) and len(ks) >= 2:
                    key_seeds.append((str(c_existing.get("key_latin", "CAND")), [int(x) % M for x in ks]))
            for k_label, k_seq in key_seeds[:4]:
                if not k_seq or (cancel_event is not None and cancel_event.is_set()):
                    break
                fst_word_ends = [b - 1 for b in word_bounds_9b if b > 0] if word_bounds_9b else None
                fst_res = unified_fst_sweep(
                    indices,
                    k_seq,
                    word_end_positions=fst_word_ends,
                    cancel_event=cancel_event,
                )
                hypothesis_counts["anti_repeat_beam"] += int(fst_res.get("n_tested_hypotheses", 0))
                for fhit in fst_res.get("candidates", [])[:2]:
                    if float(fhit.get("score", -999.0)) >= -3.35:
                        _register_dec_candidate(
                            method=f"FST_{fhit['rule'].trigger.upper()}_{fhit['rule'].action.upper()}",
                            dec_indices=fhit["dec_indices"],
                            key_shifts=k_seq,
                            key_runes=indices_to_runes(k_seq),
                            key_latin=k_label,
                            period=len(k_seq),
                            tier=1,
                        )
                if anti_repeat:
                    rust_on = is_rust_available()
                    sb_beam = 256 if rust_on else 64
                    sb_max_skip = (6 if deep else 4) if rust_on else 4
                    for s_mode in ("sub", "add"):
                        hypothesis_counts["anti_repeat_beam"] += 1
                        bhit = decode_skip_aware_beam(
                            indices,
                            k_seq,
                            beam_width=sb_beam,
                            max_skip=sb_max_skip,
                            mode=s_mode,
                            skip_model="strict_rejection",
                            cancel_event=cancel_event,
                        )
                        if float(bhit.get("score", -999.0)) >= -3.35:
                            _register_dec_candidate(
                                method=f"SKIP_BEAM_{s_mode.upper()}",
                                dec_indices=bhit["dec_indices"],
                                key_shifts=k_seq,
                                key_runes=indices_to_runes(k_seq),
                                key_latin=f"{k_label} (skips={bhit.get('total_skips', 0)})",
                                period=len(k_seq),
                                tier=1,
                            )

        if (hill_dim >= 2 or deep) and n >= 16:
            from ciphers.hill29 import sweep_hill_ciphertext_only

            h_dims = (hill_dim,) if hill_dim >= 2 else (2, 3)
            for hd in h_dims:
                if n < hd * 4 or (cancel_event is not None and cancel_event.is_set()):
                    continue
                h_res = sweep_hill_ciphertext_only(
                    indices,
                    dim=hd,
                    top_rows=32 if hill_dim >= 2 else 24,
                    allow_affine=True,
                    phase_offsets=range(hd) if deep else (0,),
                    top_k=3,
                    cancel_event=cancel_event,
                )
                hypothesis_counts["hill29"] += int(h_res.get("n_tested_hypotheses", 0))
                for hhit in h_res.get("candidates", [])[:2]:
                    if float(hhit.get("score", -999.0)) >= -3.35:
                        _register_dec_candidate(
                            method=hhit["method"],
                            dec_indices=hhit["dec_indices"],
                            key_shifts=[],
                            key_runes="",
                            key_latin=f"Hill(d={hd}, phase={hhit.get('phase', 0)})",
                            period=hd,
                            tier=1,
                        )

        if (sbox or deep) and n >= 12:
            from ciphers.spectral_sbox import sweep_nonlinear_z29

            sb_res = sweep_nonlinear_z29(indices, top_k=4, cancel_event=cancel_event)
            hypothesis_counts["nonlinear_sbox"] += int(sb_res.get("n_tested_hypotheses", 0))
            for shit in sb_res.get("candidates", [])[:2]:
                if float(shit.get("score", -999.0)) >= -3.35:
                    _register_dec_candidate(
                        method=shit["method"],
                        dec_indices=shit["dec_indices"],
                        key_shifts=[],
                        key_runes="",
                        key_latin=f"SBox({shit['family']}: {shit['params']})",
                        period=0,
                        tier=1,
                    )

        if (route_2d or deep or triage.get("classification") == "TRANSPOSITION_LAYER") and n >= 16:
            from ciphers.transposition_2d import sweep_2d_routes_z29

            r2d_res = sweep_2d_routes_z29(
                target_text,
                include_splits=True,
                downstream_caesar=bool(deep or route_2d),
                top_k=4,
                cancel_event=cancel_event,
            )
            hypothesis_counts["route_2d"] += int(r2d_res.get("n_tested_hypotheses", 0))
            for rhit in r2d_res.get("candidates", [])[:2]:
                if float(rhit.get("score", -999.0)) >= -3.35:
                    _register_dec_candidate(
                        method=f"ROUTE_2D_{rhit['method'].upper()}",
                        dec_indices=rhit["dec_indices"],
                        key_shifts=[],
                        key_runes="",
                        key_latin=f"shift={rhit.get('shift', 0)}, atbash={rhit.get('atbash', False)}",
                        period=0,
                        tier=1,
                    )

        if n >= 24 and (triage.get("classification") == "MONOALPHABETIC_SUBSTITUTION" or (deep and best_so_far < -2.65)):
            from ciphers.spectral_masc import solve_masc_beam_search

            hypothesis_counts["spectral_masc"] += 1
            masc_beam_w = (1024 if deep else 512) if is_rust_available() else (160 if deep else 96)
            sm_hit = solve_masc_beam_search(
                indices,
                beam_width=masc_beam_w,
                polish_with_sa=bool(deep),
                seed=effective_seed,
                cancel_event=cancel_event,
            )
            if float(sm_hit.get("composite_score", sm_hit.get("score", -999.0))) >= -3.35:
                _register_dec_candidate(
                    method="SPECTRAL_MASC_BEAM",
                    dec_indices=sm_hit["dec_indices"],
                    key_shifts=[],
                    key_runes="",
                    key_latin="Spectral+5gram Beam",
                    period=0,
                    tier=1,
                )

        if quagmire and n >= 16:
            from ciphers.quagmire_gromark import solve_quagmire_z29

            q_res = solve_quagmire_z29(indices, restarts=2 if deep else 0, steps=600, top_k=3, seed=effective_seed, cancel_event=cancel_event)
            hypothesis_counts["quagmire"] += int(q_res.get("n_tested_hypotheses", 0))
            for qhit in q_res.get("candidates", [])[:2]:
                if float(qhit.get("score", -999.0)) >= -3.35:
                    _register_dec_candidate(
                        method=str(qhit.get("method", "QUAGMIRE_3")),
                        dec_indices=qhit["dec_indices"],
                        key_shifts=qhit.get("shifts", []),
                        key_runes="",
                        key_latin=f"kw={qhit.get('keyword', '')}",
                        period=int(qhit.get("period", 0)),
                        tier=1,
                    )

        if gromark and n >= 16:
            from ciphers.quagmire_gromark import solve_gromark_z29

            g_res = solve_gromark_z29(indices, primer_lens=(2, 3), anti_repeat=bool(anti_repeat), top_k=3, seed=effective_seed, cancel_event=cancel_event)
            hypothesis_counts["gromark"] += int(g_res.get("n_tested_hypotheses", 0))
            for ghit in g_res.get("candidates", [])[:2]:
                if float(ghit.get("score", -999.0)) >= -3.35:
                    _register_dec_candidate(
                        method=str(ghit.get("method", "GROMARK_Z29")),
                        dec_indices=ghit["dec_indices"],
                        key_shifts=ghit.get("primer", []),
                        key_runes="",
                        key_latin=f"lags={ghit.get('lags', [])}",
                        period=0,
                        tier=1,
                    )

        if prng and n >= 12:
            from ciphers.prng_sweep import sweep_prng_hypotheses

            p_res = sweep_prng_hypotheses(indices, budget=max(0, int(prng_budget)), f_skip=bool(f_skip), anti_repeat=bool(anti_repeat), top_k=3, cancel_event=cancel_event)
            hypothesis_counts["prng"] += int((p_res.get("coverage") or {}).get("n_eff", 0))
            for phit in p_res.get("candidates", [])[:2]:
                if float(phit.get("score", -999.0)) >= -3.35:
                    _register_dec_candidate(
                        method=str(phit.get("method", "PRNG_SWEEP")),
                        dec_indices=phit["dec_indices"],
                        key_shifts=[],
                        key_runes="",
                        key_latin=f"{phit.get('generator', '')}:{phit.get('seed', '')}",
                        period=0,
                        tier=1,
                    )

        if homophonic and n >= 16:
            from ciphers.homophonic import homophonic_gibbs_solve

            h_res = homophonic_gibbs_solve(indices, k_plain=26, chains=2, sweeps=120, burn_in=40, transposition_routes=bool(route_2d), seed=effective_seed, cancel_event=cancel_event)
            hypothesis_counts["homophonic"] += 1
            if h_res.get("dec_indices") and float(h_res.get("score", -999.0)) >= -3.35:
                _register_dec_candidate(
                    method="HOMOPHONIC_GIBBS",
                    dec_indices=h_res["dec_indices"],
                    key_shifts=[],
                    key_runes="",
                    key_latin=f"H_post={h_res.get('mean_posterior_entropy', 0.0)}",
                    period=0,
                    tier=1,
                )

    phase_timings_ms["phase_9b"] = round((time.perf_counter() - _t9b) * 1000.0, 2)

    # Step 9c: Deduplicate by plaintext_runes + ANE Pre-Filter (top max(28, top_k * 4))
    _t9c = time.perf_counter()
    candidates = _deduplicate_candidates(candidates)
    candidates.sort(key=lambda x: -x["score"])

    if use_ane and is_ane_available() and score_candidate_naturalness_neural is not None and candidates:
        try:
            ane_pool = candidates[:max(28, top_k * 4)]
            pt_list = []
            for c in ane_pool:
                pt = c.get("plaintext_latin", "")
                if segment_latin_viterbi is not None and pt and not any(ch in pt for ch in (" ", "\n", "\t", "-", ".")):
                    pt = segment_latin_viterbi(pt)
                pt_list.append(pt)
            n_scores = score_candidate_naturalness_neural(pt_list)
            for c, ns in zip(ane_pool, n_scores):
                c["neural_score"] = ns
                c["blended_score"] = round(c["score"] + 0.35 * ns, 4)
            candidates.sort(key=lambda x: -x.get("blended_score", x["score"]))
        except (RuntimeError, ValueError, TypeError):
            candidates.sort(key=lambda x: -x["score"])

    if use_glm and build_high_order_z29_lm is not None and candidates:
        try:
            glm_lm = build_high_order_z29_lm(order=4, lm_mode="glm", cache_dir=None)
            glm_pool = candidates[:max(28, top_k * 4)]
            glm_uniform = math.log(1.0 / 29.0)
            for c in glm_pool:
                c_runes = c.get("plaintext_runes") or ""
                c_idx = [INDEX_BY_RUNE[ch] for ch in c_runes if ch in INDEX_BY_RUNE]
                if c_idx and hasattr(glm_lm, "score_sequence"):
                    c["glm_score"] = round(float(glm_lm.score_sequence(c_idx)), 4)
                elif c_idx and hasattr(glm_lm, "log_prob"):
                    total_lp = sum(float(glm_lm.log_prob(c_idx[max(0, i - 3):i], c_idx[i])) for i in range(len(c_idx)))
                    c["glm_score"] = round(total_lp / len(c_idx), 4)
                else:
                    c["glm_score"] = round(glm_uniform, 4)
                c["glm_coherent"] = bool(c_idx and c["glm_score"] >= -2.75)
                glm_lift = c["glm_score"] - glm_uniform
                base_blend = float(c.get("blended_score", c["score"]))
                c["blended_score"] = round(base_blend + 0.25 * glm_lift, 4)
            candidates.sort(key=lambda x: -x.get("blended_score", x["score"]))
        except (RuntimeError, ValueError, TypeError, AttributeError):
            pass
    if is_rust_available() and build_high_order_z29_lm is not None and candidates:
        try:
            high_lm = build_high_order_z29_lm(order=5, cache_dir=None)
            rust_lm_obj = getattr(high_lm, "_rust_lm", None)
            if rust_lm_obj is not None and hasattr(rust_lm_obj, "score_batch_par"):
                pool_9c = candidates[:max(28, top_k * 4)]
                seqs_9c = [
                    [INDEX_BY_RUNE[ch] for ch in (c.get("plaintext_runes") or "") if ch in INDEX_BY_RUNE]
                    for c in pool_9c
                ]
                non_empty_idx = [idx_s for idx_s, s_q in enumerate(seqs_9c) if s_q]
                if non_empty_idx:
                    r_scores = rust_lm_obj.score_batch_par([seqs_9c[idx_s] for idx_s in non_empty_idx])
                    for idx_s, r_sc in zip(non_empty_idx, r_scores):
                        pool_9c[idx_s]["rust_lm_score"] = round(float(r_sc), 4)
        except (RuntimeError, ValueError, TypeError, AttributeError, OSError):
            pass

    phase_timings_ms["phase_9c"] = round((time.perf_counter() - _t9c) * 1000.0, 2)

    # Reserve at least 2 slots for tier == 1 candidates in top_k (e.g. top_k=5) when available
    if top_k <= 0:
        top_candidates = []
    else:
        t1_cands = [c for c in candidates if c.get("tier") == 1]
        reserve_slots = min(2, max(1, top_k - 1), len(t1_cands)) if top_k >= 2 else 0
        reserved_t1 = t1_cands[:reserve_slots]
        reserved_ids = {id(c) for c in reserved_t1}
        remaining = [c for c in candidates if id(c) not in reserved_ids]
        top_candidates = reserved_t1 + remaining[:max(0, top_k - len(reserved_t1))]
        top_candidates.sort(key=lambda x: -x.get("blended_score", x["score"]))

    # Step 10: Uniform Validation & Significance across ALL top_candidates[:top_k]
    if _check_cancelled(10, "Surrogate Shuffle Significance Validation"):
        return _attach_deferred_payload({"page_id": page_key, "rune_count": n, "cancelled": True, "top_candidates": top_candidates, "winner": top_candidates[0] if top_candidates else None, "calc_steps": calc_steps, "effective_seed": effective_seed, "early_exit": False, "hypothesis_counts": hypothesis_counts, "phase_timings_ms": phase_timings_ms})

    _t10 = time.perf_counter()
    if emitter:
        emitter.emit_phase(10, 10, "Surrogate Shuffle Significance Validation", PhaseStatus.STARTED)

    _run_phase10_validation(top_candidates)
    phase_timings_ms["phase_10"] = round((time.perf_counter() - _t10) * 1000.0, 2)

    best_candidate = top_candidates[0] if top_candidates else None
    sig_info_best = best_candidate.get("significance") if best_candidate else None

    # Automatic SQLite Ledger Logging
    if best_candidate:
        input_digest = f"runes_{n}_{compute_unigram_ic(indices):.4f}"
        params = {
            "method": best_candidate["method"],
            "period": best_candidate.get("period", 0),
            "key": best_candidate.get("key_latin", ""),
            "score": best_candidate["score"],
            "z_score": sig_info_best["z_score"] if sig_info_best else 0.0,
            "p_adj": sig_info_best["p_adj"] if sig_info_best else 1.0,
        }
        _log_canonical(
            page=page_key,
            method=best_candidate["method"],
            parameters=params,
            input_digest=input_digest,
            score=best_candidate["score"],
            passed=bool(sig_info_best and sig_info_best["is_statistically_significant"]),
            result_preview=best_candidate["plaintext_latin"][:150],
            interrupter_mode_tag=str(best_candidate.get("interrupter_mode", effective_interrupter_mode)),
            unicity_status_tag=str(best_candidate.get("unicity_status", "IDENTIFIABLE")),
        )

    tested_words_count = 0
    if (not defer_ledger_writes) and get_tested_words:
        try:
            tested_words_count = len(get_tested_words(page=page_key))
        except (OSError, RuntimeError, ValueError):
            pass

    if emitter:
        emitter.emit_phase(10, 10, "Surrogate Shuffle Significance Validation", PhaseStatus.COMPLETED)

    return _attach_deferred_payload({
        "page_id": page_key,
        "rune_count": n,
        "triage": triage,
        "estimated_periods": periods[:5],
        "top_period": top_period,
        "top_candidates": top_candidates,
        "crib_drag_hits": crib_hits[:5],
        "winner": best_candidate,
        "recorded_attempts_count": len(attempts_to_record) if "attempts_to_record" in locals() else 0,
        "total_page_tested_words": tested_words_count,
        "calc_steps": calc_steps,
        "cancelled": False,
        "early_exit": early_exit,
        "effective_seed": effective_seed,
        "hypothesis_counts": hypothesis_counts,
        "phase_timings_ms": phase_timings_ms,
        "hardware": {
            "metal_gpu": get_metal_device_info() if is_metal_available() else {"available": False},
            "neural_engine": get_ane_device_info() if is_ane_available() else {"available": False},
        },
    })
