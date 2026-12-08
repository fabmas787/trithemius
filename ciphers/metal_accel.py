"""
Metal GPU Acceleration Interface for Trithemius & Cicada 3301 Cryptanalysis.
Leverages Apple Silicon Metal Compute Shaders and Unified Memory Architecture (UMA)
to perform high-throughput combinatorial key scoring, compound phrase multi-word sweeps,
and parallel Monte Carlo surrogate shuffles.
"""

from __future__ import annotations

import ctypes
import logging
import math
import os
import subprocess
import sys
import threading
from typing import List, Tuple, Dict, Any, Optional, Sequence, Union

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    np = None
    HAS_NUMPY = False

logger = logging.getLogger("metal_accel")

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
DYLIB_PATH = os.path.join(CURRENT_DIR, "metal_engine.dylib")
SOURCE_PATH = os.path.join(CURRENT_DIR, "metal_engine.m")

_LIB: Optional[ctypes.CDLL] = None
_METAL_AVAILABLE: Optional[bool] = None
_LOAD_LOCK = threading.Lock()
_EXPECTED_ABI_VERSION = 3


def compile_metal_dylib() -> bool:
    """Compile the Metal Objective-C compute engine into a shared library using system clang."""
    if sys.platform != "darwin":
        return False
    if not os.path.exists(SOURCE_PATH):
        logger.warning(f"Metal engine source file not found at {SOURCE_PATH}")
        return False

    tmp_dylib = os.path.join(CURRENT_DIR, f".metal_engine_{os.getpid()}.{threading.get_ident()}.dylib")
    cmd = [
        "clang",
        "-shared",
        "-fPIC",
        "-fobjc-arc",
        "-framework", "Metal",
        "-framework", "Foundation",
        "-O3",
        "-o", tmp_dylib,
        SOURCE_PATH
    ]
    try:
        subprocess.run(cmd, capture_output=True, text=True, check=True)
        if os.path.exists(tmp_dylib):
            os.replace(tmp_dylib, DYLIB_PATH)
        return os.path.exists(DYLIB_PATH)
    except Exception as e:
        logger.warning(f"Compilation of Metal engine failed: {e}")
        return False
    finally:
        if os.path.exists(tmp_dylib):
            try:
                os.remove(tmp_dylib)
            except OSError:
                pass


def _load_metal_lib() -> Optional[ctypes.CDLL]:
    """Load and initialize the Metal dynamic library via ctypes."""
    global _LIB, _METAL_AVAILABLE
    if os.environ.get("TRITHEMIUS_NO_METAL", "") in ("1", "true", "TRUE"):
        return None
    if _LIB is not None:
        return _LIB
    if _METAL_AVAILABLE is False:
        return None

    with _LOAD_LOCK:
        if _LIB is not None:
            return _LIB
        if _METAL_AVAILABLE is False:
            return None
        needs_compile = not os.path.exists(DYLIB_PATH)
        if not needs_compile and os.path.exists(SOURCE_PATH):
            if os.path.getmtime(SOURCE_PATH) > os.path.getmtime(DYLIB_PATH):
                needs_compile = True

        if needs_compile:
            if not compile_metal_dylib():
                _METAL_AVAILABLE = False
                return None

        try:
            lib = ctypes.CDLL(DYLIB_PATH)
            abi_fn = getattr(lib, "metal_engine_abi_version", None)
            abi_ok = False
            if abi_fn is not None:
                abi_fn.argtypes = []
                abi_fn.restype = ctypes.c_int
                abi_ok = abi_fn() == _EXPECTED_ABI_VERSION
            if not abi_ok:
                if not compile_metal_dylib():
                    _METAL_AVAILABLE = False
                    return None
                lib = ctypes.CDLL(DYLIB_PATH)
                abi_fn = getattr(lib, "metal_engine_abi_version", None)
                if abi_fn is None:
                    _METAL_AVAILABLE = False
                    return None
                abi_fn.argtypes = []
                abi_fn.restype = ctypes.c_int
                if abi_fn() != _EXPECTED_ABI_VERSION:
                    _METAL_AVAILABLE = False
                    return None
            # Configure function prototypes
            lib.metal_init.restype = ctypes.c_int
            lib.metal_init.argtypes = []

            lib.metal_get_device_name.restype = ctypes.c_char_p
            lib.metal_get_device_name.argtypes = []

            lib.metal_get_max_buffer_size.restype = ctypes.c_uint64
            lib.metal_get_max_buffer_size.argtypes = []

            lib.metal_score_keys_batch.restype = ctypes.c_int
            lib.metal_score_keys_batch.argtypes = [
                ctypes.POINTER(ctypes.c_float),          # t_table
                ctypes.POINTER(ctypes.c_uint8),          # keys
                ctypes.c_int,                            # num_keys
                ctypes.c_int,                            # period
                ctypes.POINTER(ctypes.c_float),          # out_scores
            ]

            lib.metal_sweep_2words.restype = ctypes.c_int
            lib.metal_sweep_2words.argtypes = [
                ctypes.POINTER(ctypes.c_float),          # t_table
                ctypes.POINTER(ctypes.c_uint8),          # words_chars
                ctypes.c_int,                            # total_chars
                ctypes.POINTER(ctypes.c_uint32),         # offsets
                ctypes.POINTER(ctypes.c_uint32),         # lengths
                ctypes.c_int,                            # num_words
                ctypes.c_int,                            # period
                ctypes.c_float,                          # threshold
                ctypes.c_int,                            # max_hits
                ctypes.POINTER(ctypes.c_uint32),         # out_i
                ctypes.POINTER(ctypes.c_uint32),         # out_j
                ctypes.POINTER(ctypes.c_float),          # out_scores
                ctypes.POINTER(ctypes.c_int),            # out_num_hits
            ]

            lib.metal_sweep_3words.restype = ctypes.c_int
            lib.metal_sweep_3words.argtypes = [
                ctypes.POINTER(ctypes.c_float),          # t_table
                ctypes.POINTER(ctypes.c_uint8),          # words_chars
                ctypes.c_int,                            # total_chars
                ctypes.POINTER(ctypes.c_uint32),         # offsets
                ctypes.POINTER(ctypes.c_uint32),         # lengths
                ctypes.c_int,                            # num_words
                ctypes.c_int,                            # period
                ctypes.c_float,                          # threshold
                ctypes.c_int,                            # max_hits
                ctypes.POINTER(ctypes.c_uint32),         # out_i
                ctypes.POINTER(ctypes.c_uint32),         # out_j
                ctypes.POINTER(ctypes.c_uint32),         # out_l
                ctypes.POINTER(ctypes.c_float),          # out_scores
                ctypes.POINTER(ctypes.c_int),            # out_num_hits
            ]

            lib.metal_surrogate_shuffles.restype = ctypes.c_int
            lib.metal_surrogate_shuffles.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),          # ciphertext
                ctypes.c_int,                            # n
                ctypes.POINTER(ctypes.c_float),          # unigram_logp
                ctypes.c_int,                            # period
                ctypes.c_int,                            # num_trials
                ctypes.c_uint32,                         # base_seed
                ctypes.POINTER(ctypes.c_float),          # out_scores
            ]

            lib.metal_scan_running_key_chunk.restype = ctypes.c_int
            lib.metal_scan_running_key_chunk.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),          # cipher_indices
                ctypes.c_uint32,                         # cipher_len
                ctypes.POINTER(ctypes.c_uint8),          # key_stream
                ctypes.c_uint32,                         # key_len
                ctypes.POINTER(ctypes.c_float),          # unigram_table
                ctypes.POINTER(ctypes.c_float),          # bigram_table
                ctypes.c_uint32,                         # start_offset
                ctypes.c_uint32,                         # num_offsets
                ctypes.c_uint32,                         # step
                ctypes.c_uint32,                         # mode
                ctypes.POINTER(ctypes.c_float),          # out_scores
            ]

            init_res = lib.metal_init()
            if init_res != 0:
                logger.warning(f"metal_init returned non-zero code: {init_res}")
                _METAL_AVAILABLE = False
                return None

            _LIB = lib
            _METAL_AVAILABLE = True
            return _LIB
        except Exception as e:
            logger.warning(f"Failed to load Metal library: {e}")
            _METAL_AVAILABLE = False
            return None


def is_metal_available() -> bool:
    """Return True if Apple Metal GPU compute acceleration is operational."""
    global _METAL_AVAILABLE
    if os.environ.get("TRITHEMIUS_NO_METAL", "") in ("1", "true", "TRUE"):
        return False
    if np is None or not HAS_NUMPY:
        return False
    if _METAL_AVAILABLE is None:
        _load_metal_lib()
    return bool(_METAL_AVAILABLE)


def get_metal_device_info() -> Dict[str, Any]:
    """Return metadata about the Apple Silicon Metal GPU device."""
    if not is_metal_available():
        return {
            "available": False,
            "device_name": "None",
            "max_buffer_bytes": 0,
            "max_buffer_mb": 0.0,
        }
    lib = _load_metal_lib()
    if not lib:
        return {
            "available": False,
            "device_name": "None",
            "max_buffer_bytes": 0,
            "max_buffer_mb": 0.0,
        }
    
    dev_name = lib.metal_get_device_name().decode("utf-8")
    max_buf = lib.metal_get_max_buffer_size()
    return {
        "available": True,
        "device_name": dev_name,
        "max_buffer_bytes": max_buf,
        "max_buffer_mb": round(max_buf / (1024 * 1024), 2),
        "unified_memory": True,
    }


def _normalize_key_matrix(
    keys: np.ndarray,
    period: int,
    already_mod29: bool,
) -> np.ndarray:
    """Return a C-contiguous uint8 (num_keys, period) matrix for 2D ndarray keys."""
    if keys.shape[1] == period:
        if already_mod29 and keys.dtype == np.uint8 and keys.flags.c_contiguous:
            return keys
        return np.ascontiguousarray(keys if already_mod29 else (keys % 29), dtype=np.uint8)
    col_idx = np.arange(period, dtype=np.int64) % keys.shape[1]
    sliced = keys[:, col_idx]
    return np.ascontiguousarray(sliced if already_mod29 else (sliced % 29), dtype=np.uint8)


def metal_score_keys_batch(
    t_table: Sequence[Sequence[float]],
    keys: Union[np.ndarray, Sequence[Sequence[int]]],
    period: int,
    already_mod29: bool = False,
) -> List[float]:
    """
    Score a batch of candidate keys against a T-table on the Metal GPU in parallel.
    Falls back to vectorized CPU scoring if Metal is unavailable.
    """
    num_keys = len(keys)
    if num_keys == 0:
        return []
    if period <= 0:
        return [0.0] * num_keys

    is_np_2d = np is not None and isinstance(keys, np.ndarray) and keys.ndim == 2
    if is_np_2d:
        if keys.shape[1] == 0:
            return [0.0] * num_keys
        key_matrix: Optional[np.ndarray] = _normalize_key_matrix(keys, period, already_mod29)
        empty_indices: List[int] = []
    else:
        empty_indices = [i for i, k in enumerate(keys) if len(k) == 0]
        if len(empty_indices) == num_keys:
            return [0.0] * num_keys
        key_matrix = None

    lib = _load_metal_lib() if is_metal_available() else None
    if lib:
        try:
            flat_table = np.ascontiguousarray(t_table, dtype=np.float32).reshape((period * 29,))
            if key_matrix is None:
                key_matrix = np.zeros((num_keys, period), dtype=np.uint8)
                for i, k in enumerate(keys):
                    k_len = len(k)
                    if k_len == 0:
                        continue
                    for j in range(period):
                        val = k[j % k_len]
                        key_matrix[i, j] = val if already_mod29 else (val % 29)

            out_scores = np.zeros(num_keys, dtype=np.float32)

            t_ptr = flat_table.ctypes.data_as(ctypes.POINTER(ctypes.c_float))
            k_ptr = key_matrix.ctypes.data_as(ctypes.POINTER(ctypes.c_uint8))
            s_ptr = out_scores.ctypes.data_as(ctypes.POINTER(ctypes.c_float))

            rc = lib.metal_score_keys_batch(t_ptr, k_ptr, num_keys, period, s_ptr)
            if rc == 0:
                res = [round(float(s), 4) for s in out_scores]
                for idx in empty_indices:
                    res[idx] = 0.0
                return res
        except Exception as e:
            logger.warning(f"Metal scoring failed, using CPU fallback: {e}")

    # CPU Fallback
    if np is not None:
        t_np = np.asarray(t_table, dtype=np.float32)
        col_idx = np.arange(period)[None, :]
        if key_matrix is not None:
            raw_scores = t_np[col_idx, key_matrix].mean(axis=1)
            res = [round(float(s), 4) for s in raw_scores]
            for idx in empty_indices:
                res[idx] = 0.0
            return res

        cpu_matrix = np.zeros((num_keys, period), dtype=np.int64)
        valid_mask = np.ones(num_keys, dtype=bool)
        for i, k in enumerate(keys):
            k_len = len(k)
            if k_len == 0:
                valid_mask[i] = False
                continue
            k_arr = np.asarray(k, dtype=np.int64)
            if not already_mod29:
                k_arr = k_arr % 29
            cpu_matrix[i] = k_arr[np.arange(period) % k_len]
        raw_scores = t_np[col_idx, cpu_matrix].mean(axis=1)
        raw_scores = np.where(valid_mask, raw_scores, 0.0)
        return [round(float(s), 4) for s in raw_scores]

    scores = []
    for k in keys:
        k_len = len(k)
        if k_len == 0:
            scores.append(0.0)
            continue
        total = sum(
            t_table[i][k[i % k_len] if already_mod29 else (k[i % k_len] % 29)]
            for i in range(period)
        )
        scores.append(round(total / period, 4))
    return scores


def metal_sweep_2words(
    t_table: Sequence[Sequence[float]],
    words_shifts: Sequence[Tuple[str, Sequence[int]]],
    period: int,
    threshold: float = -2.5,
    max_hits: int = 50000
) -> List[Tuple[str, str, float]]:
    """
    Exhaustively evaluate all (W x W) compound 2-word combinations on the Metal GPU.
    Each combination w1 + w2 is evaluated against the column T-table.
    Returns list of (word1, word2, score) sorted descending by score.
    """
    num_words = len(words_shifts)
    if num_words == 0 or period <= 0 or max_hits <= 0:
        return []

    lib = _load_metal_lib() if is_metal_available() else None
    if lib:
        try:
            words_names = [w[0] for w in words_shifts]
            shifts_list = [w[1] for w in words_shifts]

            offsets = []
            lengths = []
            flat_chars = []
            curr_off = 0
            for s in shifts_list:
                s_bytes = [int(x) % 29 for x in s]
                offsets.append(curr_off)
                lengths.append(len(s_bytes))
                flat_chars.extend(s_bytes)
                curr_off += len(s_bytes)

            total_chars = len(flat_chars)
            flat_table = np.array(t_table, dtype=np.float32).reshape((period * 29,))
            chars_arr = np.array(flat_chars, dtype=np.uint8)
            offsets_arr = np.array(offsets, dtype=np.uint32)
            lengths_arr = np.array(lengths, dtype=np.uint32)

            out_i = np.zeros(max_hits, dtype=np.uint32)
            out_j = np.zeros(max_hits, dtype=np.uint32)
            out_scores = np.zeros(max_hits, dtype=np.float32)
            out_num_hits = ctypes.c_int(0)

            t_ptr = flat_table.ctypes.data_as(ctypes.POINTER(ctypes.c_float))
            c_ptr = chars_arr.ctypes.data_as(ctypes.POINTER(ctypes.c_uint8))
            off_ptr = offsets_arr.ctypes.data_as(ctypes.POINTER(ctypes.c_uint32))
            len_ptr = lengths_arr.ctypes.data_as(ctypes.POINTER(ctypes.c_uint32))
            oi_ptr = out_i.ctypes.data_as(ctypes.POINTER(ctypes.c_uint32))
            oj_ptr = out_j.ctypes.data_as(ctypes.POINTER(ctypes.c_uint32))
            sc_ptr = out_scores.ctypes.data_as(ctypes.POINTER(ctypes.c_float))

            rc = lib.metal_sweep_2words(
                t_ptr, c_ptr, total_chars, off_ptr, len_ptr,
                num_words, period, float(threshold), max_hits,
                oi_ptr, oj_ptr, sc_ptr, ctypes.byref(out_num_hits)
            )

            if rc == 0:
                n_hits = out_num_hits.value
                hits = []
                for k in range(n_hits):
                    i_idx = int(out_i[k])
                    j_idx = int(out_j[k])
                    sc = round(float(out_scores[k]), 4)
                    hits.append((words_names[i_idx], words_names[j_idx], sc))
                hits.sort(key=lambda x: -x[2])
                return hits
        except Exception as e:
            logger.warning(f"Metal 2-word sweep failed, using CPU fallback: {e}")

    # CPU Fallback
    if HAS_NUMPY and period > 0:
        t_np = np.asarray(t_table, dtype=np.float32)
        by_len: Dict[int, Tuple[List[str], np.ndarray]] = {}
        tmp_groups: Dict[int, Tuple[List[str], List[List[int]]]] = {}
        for w, s in words_shifts:
            l = len(s)
            if l not in tmp_groups:
                tmp_groups[l] = ([], [])
            tmp_groups[l][0].append(w)
            tmp_groups[l][1].append([int(x) % 29 for x in s])
        for l, (names, rows) in tmp_groups.items():
            arr = np.asarray(rows, dtype=np.int64) if l > 0 else np.zeros((len(names), 0), dtype=np.int64)
            by_len[l] = (names, arr)

        results: List[Tuple[str, str, float]] = []
        lengths_sorted = sorted(by_len.keys())
        cols = np.arange(period, dtype=np.int64)
        inv_period = 1.0 / float(period)

        for l1 in lengths_sorted:
            names1, arr1 = by_len[l1]
            n1 = len(names1)
            for l2 in lengths_sorted:
                c_len = l1 + l2
                if c_len == 0:
                    continue
                names2, arr2 = by_len[l2]
                n2 = len(names2)
                p_idx = cols % c_len

                mask1 = p_idx < l1
                if np.any(mask1):
                    k1 = cols[mask1]
                    s1_scores = t_np[k1[None, :], arr1[:, p_idx[mask1]]].sum(axis=1)
                else:
                    s1_scores = np.zeros(n1, dtype=np.float32)

                mask2 = ~mask1
                if np.any(mask2):
                    k2 = cols[mask2]
                    s2_scores = t_np[k2[None, :], arr2[:, p_idx[mask2] - l1]].sum(axis=1)
                else:
                    s2_scores = np.zeros(n2, dtype=np.float32)

                chunk = max(1, min(n1, 512))
                for start in range(0, n1, chunk):
                    end = min(n1, start + chunk)
                    mat = (s1_scores[start:end, None] + s2_scores[None, :]) * inv_period
                    ii, jj = np.nonzero(mat >= threshold)
                    if len(ii) > 0:
                        vals = mat[ii, jj]
                        for a, b, v in zip(ii.tolist(), jj.tolist(), vals.tolist()):
                            results.append((names1[start + a], names2[b], round(float(v), 4)))

        results.sort(key=lambda x: -x[2])
        return results[:max_hits]

    import heapq
    heap_2w: List[Tuple[float, str, str]] = []
    for w1, s1 in words_shifts:
        for w2, s2 in words_shifts:
            comb = list(s1) + list(s2)
            c_len = len(comb)
            if c_len == 0:
                continue
            total = sum(t_table[i][comb[i % c_len] % 29] for i in range(period))
            sc = round(total / period, 4)
            if sc >= threshold:
                if len(heap_2w) < max_hits:
                    heapq.heappush(heap_2w, (sc, w1, w2))
                elif sc > heap_2w[0][0]:
                    heapq.heapreplace(heap_2w, (sc, w1, w2))
    heap_2w.sort(key=lambda x: -x[0])
    return [(w1, w2, sc) for sc, w1, w2 in heap_2w]


def metal_sweep_3words(
    t_table: Sequence[Sequence[float]],
    words_shifts: Sequence[Tuple[str, Sequence[int]]],
    period: int,
    threshold: float = -2.3,
    max_hits: int = 20000
) -> List[Tuple[str, str, str, float]]:
    """
    Exhaustively evaluate all (W x W x W) compound 3-word combinations on the Metal GPU.
    Returns list of (w1, w2, w3, score) sorted descending by score.
    """
    num_words = len(words_shifts)
    if num_words == 0 or period <= 0 or max_hits <= 0:
        return []

    lib = _load_metal_lib() if is_metal_available() else None
    if lib:
        try:
            words_names = [w[0] for w in words_shifts]
            shifts_list = [w[1] for w in words_shifts]

            offsets = []
            lengths = []
            flat_chars = []
            curr_off = 0
            for s in shifts_list:
                s_bytes = [int(x) % 29 for x in s]
                offsets.append(curr_off)
                lengths.append(len(s_bytes))
                flat_chars.extend(s_bytes)
                curr_off += len(s_bytes)

            total_chars = len(flat_chars)
            flat_table = np.array(t_table, dtype=np.float32).reshape((period * 29,))
            chars_arr = np.array(flat_chars, dtype=np.uint8)
            offsets_arr = np.array(offsets, dtype=np.uint32)
            lengths_arr = np.array(lengths, dtype=np.uint32)

            out_i = np.zeros(max_hits, dtype=np.uint32)
            out_j = np.zeros(max_hits, dtype=np.uint32)
            out_l = np.zeros(max_hits, dtype=np.uint32)
            out_scores = np.zeros(max_hits, dtype=np.float32)
            out_num_hits = ctypes.c_int(0)

            t_ptr = flat_table.ctypes.data_as(ctypes.POINTER(ctypes.c_float))
            c_ptr = chars_arr.ctypes.data_as(ctypes.POINTER(ctypes.c_uint8))
            off_ptr = offsets_arr.ctypes.data_as(ctypes.POINTER(ctypes.c_uint32))
            len_ptr = lengths_arr.ctypes.data_as(ctypes.POINTER(ctypes.c_uint32))
            oi_ptr = out_i.ctypes.data_as(ctypes.POINTER(ctypes.c_uint32))
            oj_ptr = out_j.ctypes.data_as(ctypes.POINTER(ctypes.c_uint32))
            ol_ptr = out_l.ctypes.data_as(ctypes.POINTER(ctypes.c_uint32))
            sc_ptr = out_scores.ctypes.data_as(ctypes.POINTER(ctypes.c_float))

            rc = lib.metal_sweep_3words(
                t_ptr, c_ptr, total_chars, off_ptr, len_ptr,
                num_words, period, float(threshold), max_hits,
                oi_ptr, oj_ptr, ol_ptr, sc_ptr, ctypes.byref(out_num_hits)
            )

            if rc == 0:
                n_hits = out_num_hits.value
                hits = []
                for k in range(n_hits):
                    i_idx = int(out_i[k])
                    j_idx = int(out_j[k])
                    l_idx = int(out_l[k])
                    sc = round(float(out_scores[k]), 4)
                    hits.append((words_names[i_idx], words_names[j_idx], words_names[l_idx], sc))
                hits.sort(key=lambda x: -x[3])
                return hits
        except Exception as e:
            logger.warning(f"Metal 3-word sweep failed, using CPU fallback: {e}")

    # CPU Fallback
    import heapq
    heap_3w: List[Tuple[float, str, str, str]] = []
    for w1, s1 in words_shifts:
        for w2, s2 in words_shifts:
            for w3, s3 in words_shifts:
                comb = list(s1) + list(s2) + list(s3)
                c_len = len(comb)
                if c_len == 0:
                    continue
                total = sum(t_table[i][comb[i % c_len] % 29] for i in range(period))
                sc = round(total / period, 4)
                if sc >= threshold:
                    if len(heap_3w) < max_hits:
                        heapq.heappush(heap_3w, (sc, w1, w2, w3))
                    elif sc > heap_3w[0][0]:
                        heapq.heapreplace(heap_3w, (sc, w1, w2, w3))
    heap_3w.sort(key=lambda x: -x[0])
    return [(w1, w2, w3, sc) for sc, w1, w2, w3 in heap_3w]


def metal_surrogate_shuffles(
    ciphertext_indices: Sequence[int],
    unigram_logp: Sequence[float],
    period: int,
    num_trials: int = 10000,
    base_seed: int = 1337
) -> List[float]:
    """
    Run parallel Monte Carlo surrogate shuffles on the Metal GPU to calibrate exact empirical p-values.
    """
    n = len(ciphertext_indices)
    if n == 0 or num_trials <= 0 or period <= 0:
        return []
    if len(unigram_logp) != 29:
        raise ValueError(f"unigram_logp must have length 29, got {len(unigram_logp)}")

    lib = _load_metal_lib() if is_metal_available() else None
    if lib:
        try:
            cipher_arr = np.ascontiguousarray(ciphertext_indices, dtype=np.uint8)
            logp_arr = np.ascontiguousarray(unigram_logp, dtype=np.float32)
            out_scores = np.zeros(num_trials, dtype=np.float32)

            c_ptr = cipher_arr.ctypes.data_as(ctypes.POINTER(ctypes.c_uint8))
            lp_ptr = logp_arr.ctypes.data_as(ctypes.POINTER(ctypes.c_float))
            os_ptr = out_scores.ctypes.data_as(ctypes.POINTER(ctypes.c_float))

            rc = lib.metal_surrogate_shuffles(
                c_ptr, n, lp_ptr, period, num_trials, ctypes.c_uint32(base_seed), os_ptr
            )
            if rc == 0:
                return [round(float(s), 4) for s in out_scores]
        except Exception as e:
            logger.warning(f"Metal surrogate shuffles failed, using CPU fallback: {e}")

    # CPU Fallback
    import random
    rng = random.Random(base_seed)
    scores = []
    c_list = list(ciphertext_indices)
    for _ in range(num_trials):
        trial_score = 0.0
        for col in range(period):
            col_chars = c_list[col::period]
            if not col_chars:
                continue
            # apply random shift
            shift = rng.randint(0, 28)
            col_sum = sum(unigram_logp[(c + shift) % 29] for c in col_chars)
            trial_score += col_sum / len(col_chars)
        scores.append(round(trial_score / period, 4))
    return scores


def benchmark_metal_throughput(num_words: int = 1000, period: int = 17) -> Dict[str, Any]:
    """
    Benchmark the Apple Silicon Metal GPU throughput against synthetic vocabulary.
    Evaluates 1,000,000 combinations (1000 x 1000 pairs).
    """
    import time
    if not is_metal_available():
        return {"error": "Metal GPU is not available"}

    # Generate synthetic 1000 words
    synthetic_words = []
    for i in range(num_words):
        shifts = [(i * 7 + j * 3) % 29 for j in range(5 + (i % 7))]
        synthetic_words.append((f"WORD_{i}", shifts))

    # Generate synthetic T-table
    t_table = [[-2.5 - 0.5 * math.sin(i + j) for j in range(29)] for i in range(period)]

    t0 = time.perf_counter()
    hits = metal_sweep_2words(t_table, synthetic_words, period, threshold=-2.3, max_hits=5000)
    elapsed = time.perf_counter() - t0

    total_pairs = num_words * num_words
    rate = total_pairs / elapsed if elapsed > 0 else 0.0

    return {
        "device": get_metal_device_info().get("device_name", "Apple GPU"),
        "combinations_tested": total_pairs,
        "elapsed_seconds": round(elapsed, 4),
        "combinations_per_second": round(rate, 2),
        "throughput_m_keys_per_sec": round(rate / 1_000_000, 2),
        "hits_found": len(hits),
    }


def metal_scan_running_key(
    cipher_bytes: bytes,
    key_bytes: bytes,
    unigram_flat: Sequence[float],
    bigram_flat: Sequence[float],
    mode_code: int = 0,
    step: int = 1,
    top_k: int = 200,
    chunk_size: int = 262144,
    cancel_event: Any = None,
) -> Optional[List[Tuple[float, int]]]:
    """
    Chunked Metal GPU Stage-1 running-key sweep over uint8 Z29 buffers.
    Returns list of (score, offset) sorted descending, or None if Metal is unavailable.
    """
    import heapq
    if not is_metal_available() or not HAS_NUMPY:
        return None
    lib = _load_metal_lib()
    if lib is None:
        return None

    c_len = len(cipher_bytes)
    k_len = len(key_bytes)
    if c_len == 0 or k_len < c_len or step <= 0 or top_k <= 0 or chunk_size <= 0:
        return []
    if len(unigram_flat) != 29 or len(bigram_flat) != 841:
        raise ValueError("unigram_flat must have length 29 and bigram_flat must have length 841")

    max_offset = k_len - c_len
    total_offsets = (max_offset // step) + 1

    c_np = np.ascontiguousarray(np.frombuffer(cipher_bytes, dtype=np.uint8))
    k_np = np.frombuffer(key_bytes, dtype=np.uint8)
    u_np = np.ascontiguousarray(unigram_flat, dtype=np.float32)
    b_np = np.ascontiguousarray(bigram_flat, dtype=np.float32)

    c_ptr = c_np.ctypes.data_as(ctypes.POINTER(ctypes.c_uint8))
    u_ptr = u_np.ctypes.data_as(ctypes.POINTER(ctypes.c_float))
    b_ptr = b_np.ctypes.data_as(ctypes.POINTER(ctypes.c_float))

    heap: List[Tuple[float, int]] = []
    out_buf = np.empty(min(chunk_size, total_offsets), dtype=np.float32)
    out_ptr = out_buf.ctypes.data_as(ctypes.POINTER(ctypes.c_float))

    idx_start = 0
    while idx_start < total_offsets:
        if cancel_event is not None and cancel_event.is_set():
            break
        n_chunk = min(chunk_size, total_offsets - idx_start)
        start_off = idx_start * step
        last_off = start_off + (n_chunk - 1) * step
        k_win = np.ascontiguousarray(k_np[start_off : last_off + c_len])
        k_win_ptr = k_win.ctypes.data_as(ctypes.POINTER(ctypes.c_uint8))
        rc = lib.metal_scan_running_key_chunk(
            c_ptr,
            ctypes.c_uint32(c_len),
            k_win_ptr,
            ctypes.c_uint32(len(k_win)),
            u_ptr,
            b_ptr,
            ctypes.c_uint32(0),
            ctypes.c_uint32(n_chunk),
            ctypes.c_uint32(step),
            ctypes.c_uint32(mode_code),
            out_ptr,
        )
        if rc != 0:
            return None

        chunk_scores = out_buf[:n_chunk]
        # Pre-filter on NumPy when chunk is larger than top_k to avoid Python loop overhead
        if n_chunk > top_k:
            top_local_idx = np.argpartition(chunk_scores, -top_k)[-top_k:]
        else:
            top_local_idx = range(n_chunk)

        for local_i in top_local_idx:
            s = float(chunk_scores[local_i])
            off = start_off + int(local_i) * step
            if len(heap) < top_k:
                heapq.heappush(heap, (s, off))
            elif s > heap[0][0]:
                heapq.heapreplace(heap, (s, off))

        idx_start += n_chunk

    heap.sort(key=lambda x: (-x[0], x[1]))
    return heap
