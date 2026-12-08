"""
Tier-2 CPU Hot-Path Interface (C99/clang shared library via ctypes).
Provides GIL-free, thread-safe native kernels for Z29 running-key scans,
O(1) sliding-window entropy, and batch bigram scoring, with transparent
pure-Python fallbacks when clang or the compiled dylib is unavailable.
"""

from __future__ import annotations

import ctypes
import logging
import os
import subprocess
import threading
from typing import Any, Optional, Sequence, Union

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]

logger = logging.getLogger("native_accel")

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
SOURCE_PATH = os.path.join(CURRENT_DIR, "native_engine.c")
DYLIB_PATH = os.path.join(CURRENT_DIR, "native_engine.dylib")

_LIB: Optional[ctypes.CDLL] = None
_LOAD_ATTEMPTED = False
_LOAD_LOCK = threading.Lock()
_EXPECTED_ABI_VERSION = 4


def compile_native_dylib() -> bool:
    """Compile native_engine.c into native_engine.dylib atomically using system clang."""
    if not os.path.exists(SOURCE_PATH):
        return False
    tmp_dylib = f"{DYLIB_PATH}.{os.getpid()}.{threading.get_ident()}.tmp"
    cmd = [
        "clang",
        "-O3",
        "-fPIC",
        "-shared",
        "-Wall",
        "-Wextra",
        "-lm",
        "-o",
        tmp_dylib,
        SOURCE_PATH,
    ]
    try:
        subprocess.run(cmd, capture_output=True, text=True, check=True)
        if os.path.exists(tmp_dylib):
            os.replace(tmp_dylib, DYLIB_PATH)
        return os.path.exists(DYLIB_PATH)
    except Exception as exc:
        logger.debug(f"Native C engine compilation skipped/failed: {exc}")
        return False
    finally:
        if os.path.exists(tmp_dylib):
            try:
                os.remove(tmp_dylib)
            except OSError:
                pass


def _load_native_lib() -> Optional[ctypes.CDLL]:
    """Lazily compile (if stale/missing) and load native_engine.dylib."""
    global _LIB, _LOAD_ATTEMPTED
    if os.environ.get("TRITHEMIUS_NO_NATIVE", "") in ("1", "true", "TRUE"):
        return None
    if _LIB is not None:
        return _LIB
    if _LOAD_ATTEMPTED:
        return None

    with _LOAD_LOCK:
        if _LIB is not None:
            return _LIB
        if _LOAD_ATTEMPTED:
            return None
        try:
            needs_compile = not os.path.exists(DYLIB_PATH)
            if not needs_compile and os.path.exists(SOURCE_PATH):
                if os.path.getmtime(SOURCE_PATH) > os.path.getmtime(DYLIB_PATH):
                    needs_compile = True

            if needs_compile and not compile_native_dylib():
                return None

            lib = ctypes.CDLL(DYLIB_PATH)
            abi_fn = getattr(lib, "native_engine_abi_version", None)
            abi_ok = False
            if abi_fn is not None:
                abi_fn.argtypes = []
                abi_fn.restype = ctypes.c_int32
                abi_ok = abi_fn() == _EXPECTED_ABI_VERSION
            if not abi_ok:
                if not compile_native_dylib():
                    return None
                lib = ctypes.CDLL(DYLIB_PATH)
                abi_fn = getattr(lib, "native_engine_abi_version", None)
                if abi_fn is None:
                    return None
                abi_fn.argtypes = []
                abi_fn.restype = ctypes.c_int32
                if abi_fn() != _EXPECTED_ABI_VERSION:
                    return None

            lib.rk_scan_fskip_z29.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.c_size_t,
                ctypes.c_size_t,
                ctypes.c_size_t,
                ctypes.c_size_t,
                ctypes.c_int32,
                ctypes.c_int32,
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
            ]
            lib.rk_scan_fskip_z29.restype = ctypes.c_int32

            lib.sliding_entropy_bytes.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.c_size_t,
                ctypes.c_size_t,
                ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_double),
            ]
            lib.sliding_entropy_bytes.restype = ctypes.c_int32

            lib.sliding_entropy_u32.argtypes = [
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.c_size_t,
                ctypes.c_size_t,
                ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_double),
            ]
            lib.sliding_entropy_u32.restype = ctypes.c_int32

            lib.z29_score_bigram_batch.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.c_size_t,
                ctypes.c_size_t,
                ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
            ]
            lib.z29_score_bigram_batch.restype = ctypes.c_int32

            lib.z29_score_trigram_batch.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.c_int32,
                ctypes.c_int32,
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_int32),
                ctypes.POINTER(ctypes.c_int32),
                ctypes.POINTER(ctypes.c_int32),
                ctypes.POINTER(ctypes.c_double),
                ctypes.c_int32,
                ctypes.c_int32,
                ctypes.c_int32,
                ctypes.POINTER(ctypes.c_double),
            ]
            lib.z29_score_trigram_batch.restype = ctypes.c_int32

            lib.z29_masc_sa_kernel.argtypes = [
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.POINTER(ctypes.c_double),
                ctypes.c_int32,
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
                ctypes.c_double,
                ctypes.c_double,
                ctypes.c_double,
                ctypes.c_double,
                ctypes.c_double,
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.c_int32,
                ctypes.c_double,
                ctypes.c_double,
                ctypes.c_uint64,
                ctypes.POINTER(ctypes.c_double),
            ]
            lib.z29_masc_sa_kernel.restype = ctypes.c_int32

            _LIB = lib
            return _LIB
        except Exception as exc:
            logger.debug(f"Failed to load native_engine.dylib: {exc}")
            return None
        finally:
            _LOAD_ATTEMPTED = True


def is_native_available() -> bool:
    """Return True if the C99 Tier-2 native library is compiled and loaded."""
    return _load_native_lib() is not None


def native_rk_scan_z29(
    cipher_bytes: bytes,
    key_bytes: bytes,
    start_offset: int,
    num_offsets: int,
    step: int,
    mode_code: int,
    f_skip: bool,
    unigram_flat: Sequence[float],
    bigram_flat: Sequence[float],
) -> Optional[list[float]]:
    """Run Stage-1 Z29 running-key scan in C99; returns None if unavailable."""
    lib = _load_native_lib()
    if lib is None or num_offsets <= 0 or start_offset < 0 or step <= 0:
        return None
    if len(unigram_flat) != 29 or len(bigram_flat) != 841:
        raise ValueError("unigram_flat must have length 29 and bigram_flat must have length 841")

    c_len = len(cipher_bytes)
    k_len = len(key_bytes)
    c_arr = (ctypes.c_uint8 * max(1, c_len)).from_buffer_copy(cipher_bytes) if c_len > 0 else (ctypes.c_uint8 * 1)(0)
    k_arr = (ctypes.c_uint8 * max(1, k_len)).from_buffer_copy(key_bytes) if k_len > 0 else (ctypes.c_uint8 * 1)(0)
    u_arr = (ctypes.c_double * 29)(*unigram_flat)
    b_arr = (ctypes.c_double * 841)(*bigram_flat)
    out_arr = (ctypes.c_double * num_offsets)()

    rc = lib.rk_scan_fskip_z29(
        c_arr,
        ctypes.c_size_t(c_len),
        k_arr,
        ctypes.c_size_t(k_len),
        ctypes.c_size_t(start_offset),
        ctypes.c_size_t(num_offsets),
        ctypes.c_size_t(step),
        ctypes.c_int32(mode_code),
        ctypes.c_int32(1 if f_skip else 0),
        u_arr,
        b_arr,
        out_arr,
    )
    if rc != 0:
        return None
    return list(out_arr)


def native_sliding_entropy_bytes(
    data: bytes,
    window_size: int,
    step: int,
) -> Optional[list[float]]:
    """Compute O(1) sliding-window Shannon entropy over bytes in C99."""
    lib = _load_native_lib()
    if lib is None or window_size <= 0 or step <= 0 or len(data) < window_size:
        return None

    n = len(data)
    out_count = ((n - window_size) // step) + 1
    d_arr = (ctypes.c_uint8 * n).from_buffer_copy(data)
    out_arr = (ctypes.c_double * out_count)()

    rc = lib.sliding_entropy_bytes(
        d_arr,
        ctypes.c_size_t(n),
        ctypes.c_size_t(window_size),
        ctypes.c_size_t(step),
        out_arr,
    )
    if rc != 0:
        return None
    return list(out_arr)


def native_sliding_entropy_text(
    text: str,
    window_size: int,
    step: int,
) -> Optional[list[float]]:
    """Compute O(1) sliding-window Shannon entropy over arbitrary Unicode str in C99."""
    lib = _load_native_lib()
    n = len(text)
    if lib is None or window_size <= 0 or step <= 0 or n < window_size or window_size > 2048:
        return None

    raw = text.encode("utf-32-le")
    out_count = ((n - window_size) // step) + 1
    d_arr = (ctypes.c_uint32 * n).from_buffer_copy(raw)
    out_arr = (ctypes.c_double * out_count)()

    rc = lib.sliding_entropy_u32(
        d_arr,
        ctypes.c_size_t(n),
        ctypes.c_size_t(window_size),
        ctypes.c_size_t(step),
        out_arr,
    )
    if rc != 0:
        return None
    return list(out_arr)


def _as_u8_ptr(
    data: Union[bytes, bytearray, memoryview, Sequence[int], Any],
    *,
    allow_seq: bool = False,
) -> tuple[Any, int, Any, Optional[int]]:
    """Return (ctypes_u8_ptr, byte_len, keepalive_obj, max_val_or_none)."""
    if np is not None and isinstance(data, np.ndarray):
        if data.size == 0:
            return (ctypes.c_uint8 * 1)(0), 0, data, None
        if data.dtype != np.uint8:
            min_v = int(data.min())
            max_v = int(data.max())
            if min_v < 0 or max_v > 255:
                raise ValueError(f"Array values must be in 0..255, got range [{min_v}, {max_v}]")
        buf = np.ascontiguousarray(data, dtype=np.uint8)
        nbytes = int(buf.nbytes)
        return buf.ctypes.data_as(ctypes.POINTER(ctypes.c_uint8)), nbytes, buf, int(buf.max())
    if isinstance(data, bytearray):
        nbytes = len(data)
        if nbytes == 0:
            return (ctypes.c_uint8 * 1)(0), 0, data, None
        return (ctypes.c_uint8 * nbytes).from_buffer(data), nbytes, data, max(data)
    if isinstance(data, memoryview):
        mv = data.cast("B") if data.c_contiguous else memoryview(data.tobytes())
        nbytes = mv.nbytes
        if nbytes == 0:
            return (ctypes.c_uint8 * 1)(0), 0, mv, None
        c_buf = (
            (ctypes.c_uint8 * nbytes).from_buffer(mv)
            if not mv.readonly
            else (ctypes.c_uint8 * nbytes).from_buffer_copy(mv)
        )
        return c_buf, nbytes, mv, max(mv)
    if isinstance(data, bytes):
        nbytes = len(data)
        if nbytes == 0:
            return (ctypes.c_uint8 * 1)(0), 0, data, None
        return (ctypes.c_uint8 * nbytes).from_buffer_copy(data), nbytes, data, max(data)
    if allow_seq:
        raw = bytes(int(x) for x in data)
        nbytes = len(raw)
        if nbytes == 0:
            return (ctypes.c_uint8 * 1)(0), 0, raw, None
        return (ctypes.c_uint8 * nbytes).from_buffer_copy(raw), nbytes, raw, max(raw)
    raise TypeError(f"Expected bytes, bytearray, memoryview, or np.ndarray, got {type(data).__name__}")


def _as_f64_ptr(seq: Union[Sequence[float], Any], expected_len: Optional[int] = None, name: str = "array") -> tuple[Any, Any]:
    """Return (ctypes_f64_ptr, keepalive_obj) for a float64 ndarray or Python sequence."""
    if np is not None and isinstance(seq, np.ndarray):
        if expected_len is not None and int(seq.size) != expected_len:
            raise ValueError(f"{name} must have length {expected_len}, got {int(seq.size)}")
        arr = np.ascontiguousarray(seq, dtype=np.float64)
        if arr.size == 0:
            return (ctypes.c_double * 1)(0.0), arr
        return arr.ctypes.data_as(ctypes.POINTER(ctypes.c_double)), arr
    if expected_len is not None and len(seq) != expected_len:
        raise ValueError(f"{name} must have length {expected_len}, got {len(seq)}")
    n = len(seq)
    if n == 0:
        return (ctypes.c_double * 1)(0.0), seq
    c_arr = (ctypes.c_double * n)(*seq)
    return c_arr, c_arr


def _as_i32_ptr(seq: Union[Sequence[int], Any]) -> tuple[Any, Any]:
    """Return (ctypes_i32_ptr, keepalive_obj) for an int32 ndarray or Python sequence."""
    if np is not None and isinstance(seq, np.ndarray):
        arr = np.ascontiguousarray(seq, dtype=np.int32)
        if arr.size == 0:
            return (ctypes.c_int32 * 1)(0), arr
        return arr.ctypes.data_as(ctypes.POINTER(ctypes.c_int32)), arr
    n = len(seq)
    if n == 0:
        return (ctypes.c_int32 * 1)(0), seq
    c_arr = (ctypes.c_int32 * n)(*seq)
    return c_arr, c_arr


def native_score_z29_batch(
    seqs_flat: Union[bytes, bytearray, memoryview, Any],
    seq_len: int,
    num_candidates: int,
    unigram_flat: Sequence[float],
    bigram_flat: Sequence[float],
) -> Optional[list[float]]:
    """Score num_candidates contiguous Z29 sequences in C99."""
    if num_candidates == 0:
        return []
    if num_candidates < 0:
        raise ValueError(f"num_candidates must be >= 0, got {num_candidates}")
    if seq_len <= 0:
        raise ValueError(f"seq_len must be > 0, got {seq_len}")

    s_ptr, seqs_byte_len, _s_keep, max_sym = _as_u8_ptr(seqs_flat)
    if seqs_byte_len == 0:
        raise ValueError(f"seqs_flat too short (0 bytes) for {num_candidates} x {seq_len}")
    if seqs_byte_len < seq_len * num_candidates:
        raise ValueError(
            f"seqs_flat too short ({seqs_byte_len} bytes) for {num_candidates} x {seq_len}"
        )
    if max_sym is not None and max_sym >= 29:
        raise ValueError("seqs_flat contains rune index >= 29")

    u_ptr, _u_keep = _as_f64_ptr(unigram_flat, 29, "unigram_flat")
    b_ptr, _b_keep = _as_f64_ptr(bigram_flat, 841, "bigram_flat")

    lib = _load_native_lib()
    if lib is None:
        return None

    out_arr = (ctypes.c_double * num_candidates)()
    rc = lib.z29_score_bigram_batch(
        s_ptr,
        ctypes.c_size_t(seqs_byte_len),
        ctypes.c_size_t(seq_len),
        ctypes.c_size_t(num_candidates),
        u_ptr,
        b_ptr,
        out_arr,
    )
    if rc == -3:
        raise ValueError("seqs_flat contains rune index >= 29")
    if rc < 0:
        raise ValueError(f"z29_score_bigram_batch failed with code {rc}")
    return list(out_arr)


def native_score_trigram_batch(
    seqs_flat: Union[bytes, bytearray, memoryview, Any],
    seq_len: int,
    num_candidates: int,
    unigram_flat: Sequence[float],
    bigram_flat: Sequence[float],
    trigram_flat: Sequence[float],
    ac_next: Optional[Sequence[int]] = None,
    ac_out_off: Optional[Sequence[int]] = None,
    ac_out_words: Optional[Sequence[int]] = None,
    word_weights: Optional[Sequence[float]] = None,
    num_words: int = 0,
) -> Optional[list[float]]:
    """Score num_candidates contiguous Z29 sequences with trigram + optional AC lexical bonus."""
    if num_candidates == 0:
        return []
    if num_candidates < 0:
        raise ValueError(f"num_candidates must be >= 0, got {num_candidates}")
    if seq_len <= 0:
        raise ValueError(f"seq_len must be > 0, got {seq_len}")
    if num_words < 0:
        raise ValueError(f"num_words must be >= 0, got {num_words}")

    s_ptr, seqs_byte_len, _s_keep, _ = _as_u8_ptr(seqs_flat)
    if seqs_byte_len < seq_len * num_candidates:
        raise ValueError(
            f"seqs_flat too short ({seqs_byte_len} bytes) for {num_candidates} x {seq_len}"
        )

    u_ptr, _u_keep = _as_f64_ptr(unigram_flat, 29, "unigram_flat")
    b_ptr, _b_keep = _as_f64_ptr(bigram_flat, 841, "bigram_flat")
    t_ptr, _t_keep = _as_f64_ptr(trigram_flat, 24389, "trigram_flat")

    if ac_next is not None and num_words > 0:
        if ac_out_off is None or ac_out_words is None or word_weights is None:
            raise ValueError("ac_out_off, ac_out_words, and word_weights are required when ac_next is set")
        ac_next_len = int(ac_next.size) if (np is not None and isinstance(ac_next, np.ndarray)) else len(ac_next)
        ac_off_len = int(ac_out_off.size) if (np is not None and isinstance(ac_out_off, np.ndarray)) else len(ac_out_off)
        ac_words_len = int(ac_out_words.size) if (np is not None and isinstance(ac_out_words, np.ndarray)) else len(ac_out_words)
        if ac_next_len == 0 or ac_next_len % 29 != 0:
            raise ValueError(f"ac_next length must be a positive multiple of 29, got {ac_next_len}")
        num_states = ac_next_len // 29
        if ac_off_len < num_states + 1:
            raise ValueError(f"ac_out_off length must be >= {num_states + 1}, got {ac_off_len}")
        ac_next_ptr, _acn_keep = _as_i32_ptr(ac_next)
        ac_off_ptr, _aco_keep = _as_i32_ptr(ac_out_off)
        ac_words_ptr, _acw_keep = _as_i32_ptr(ac_out_words)
        ww_ptr, _ww_keep = _as_f64_ptr(word_weights, num_words, "word_weights")
    else:
        num_states = 0
        ac_words_len = 0
        ac_next_ptr = ctypes.POINTER(ctypes.c_int32)()
        ac_off_ptr = ctypes.POINTER(ctypes.c_int32)()
        ac_words_ptr = ctypes.POINTER(ctypes.c_int32)()
        ww_ptr = ctypes.POINTER(ctypes.c_double)()

    lib = _load_native_lib()
    if lib is None:
        return None

    out_arr = (ctypes.c_double * num_candidates)()
    rc = lib.z29_score_trigram_batch(
        s_ptr,
        ctypes.c_int32(num_candidates),
        ctypes.c_int32(seq_len),
        u_ptr,
        b_ptr,
        t_ptr,
        ac_next_ptr,
        ac_off_ptr,
        ac_words_ptr,
        ww_ptr,
        ctypes.c_int32(num_words),
        ctypes.c_int32(num_states),
        ctypes.c_int32(ac_words_len),
        out_arr,
    )
    if rc < 0:
        raise ValueError(f"z29_score_trigram_batch failed with code {rc}")
    return list(out_arr)


def native_masc_sa_kernel(
    c_uni: Sequence[float],
    c_bi: Sequence[float],
    tri_c1: Union[bytes, bytearray, memoryview, Sequence[int], Any],
    tri_c2: Union[bytes, bytearray, memoryview, Sequence[int], Any],
    tri_c3: Union[bytes, bytearray, memoryview, Sequence[int], Any],
    tri_w: Sequence[float],
    lm_uni: Sequence[float],
    lm_bi: Sequence[float],
    lm_tri: Optional[Sequence[float]],
    w_u: float,
    w_b: float,
    w_t: float,
    entropy_reg: float,
    h_target: float,
    map_init: Union[bytes, bytearray, Sequence[int], Any],
    steps: int,
    t_start: float,
    t_end: float,
    seed: int,
) -> Optional[tuple[float, list[int]]]:
    """Run C99 simulated annealing over a Z29 MASC permutation; returns (best_score, best_map)."""
    if steps < 0:
        raise ValueError(f"steps must be >= 0, got {steps}")
    if len(map_init) != 29:
        raise ValueError(f"map_init must have length 29, got {len(map_init)}")

    cu_ptr, _cu_keep = _as_f64_ptr(c_uni, 29, "c_uni")
    cb_ptr, _cb_keep = _as_f64_ptr(c_bi, 841, "c_bi")
    lu_ptr, _lu_keep = _as_f64_ptr(lm_uni, 29, "lm_uni")
    lb_ptr, _lb_keep = _as_f64_ptr(lm_bi, 841, "lm_bi")

    num_tri = len(tri_w)
    if len(tri_c1) != num_tri or len(tri_c2) != num_tri or len(tri_c3) != num_tri:
        raise ValueError("tri_c1, tri_c2, tri_c3, and tri_w must have equal length")

    if num_tri > 0:
        if lm_tri is None:
            raise ValueError("lm_tri is required when num_tri > 0")
        lt_ptr, _lt_keep = _as_f64_ptr(lm_tri, 24389, "lm_tri")
        tc1_ptr, _, _tc1_keep, _ = _as_u8_ptr(tri_c1, allow_seq=True)
        tc2_ptr, _, _tc2_keep, _ = _as_u8_ptr(tri_c2, allow_seq=True)
        tc3_ptr, _, _tc3_keep, _ = _as_u8_ptr(tri_c3, allow_seq=True)
        tw_ptr, _tw_keep = _as_f64_ptr(tri_w, num_tri, "tri_w")
    else:
        lt_ptr = ctypes.POINTER(ctypes.c_double)()
        tc1_ptr = ctypes.POINTER(ctypes.c_uint8)()
        tc2_ptr = ctypes.POINTER(ctypes.c_uint8)()
        tc3_ptr = ctypes.POINTER(ctypes.c_uint8)()
        tw_ptr = ctypes.POINTER(ctypes.c_double)()

    lib = _load_native_lib()
    if lib is None:
        return None

    map_vals = [int(x) for x in map_init]
    if any(v < 0 or v >= 29 for v in map_vals):
        raise ValueError("map_init entries must be in 0..28")
    map_buf = (ctypes.c_uint8 * 29)(*map_vals)
    out_best = ctypes.c_double(0.0)

    rc = lib.z29_masc_sa_kernel(
        cu_ptr,
        cb_ptr,
        tc1_ptr,
        tc2_ptr,
        tc3_ptr,
        tw_ptr,
        ctypes.c_int32(num_tri),
        lu_ptr,
        lb_ptr,
        lt_ptr,
        ctypes.c_double(w_u),
        ctypes.c_double(w_b),
        ctypes.c_double(w_t),
        ctypes.c_double(entropy_reg),
        ctypes.c_double(h_target),
        map_buf,
        ctypes.c_int32(steps),
        ctypes.c_double(t_start),
        ctypes.c_double(t_end),
        ctypes.c_uint64(seed),
        ctypes.byref(out_best),
    )
    if rc < 0:
        raise ValueError(f"z29_masc_sa_kernel failed with code {rc}")
    return float(out_best.value), [int(map_buf[i]) for i in range(29)]
