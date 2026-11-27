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
from typing import Optional, Sequence

logger = logging.getLogger("native_accel")

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
SOURCE_PATH = os.path.join(CURRENT_DIR, "native_engine.c")
DYLIB_PATH = os.path.join(CURRENT_DIR, "native_engine.dylib")

_LIB: Optional[ctypes.CDLL] = None
_LOAD_ATTEMPTED = False


def compile_native_dylib() -> bool:
    """Compile native_engine.c into native_engine.dylib atomically using system clang."""
    if not os.path.exists(SOURCE_PATH):
        return False
    tmp_dylib = f"{DYLIB_PATH}.{os.getpid()}.tmp"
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
    _LOAD_ATTEMPTED = True

    needs_compile = not os.path.exists(DYLIB_PATH)
    if not needs_compile and os.path.exists(SOURCE_PATH):
        if os.path.getmtime(SOURCE_PATH) > os.path.getmtime(DYLIB_PATH):
            needs_compile = True

    if needs_compile and not compile_native_dylib():
        return None

    try:
        lib = ctypes.CDLL(DYLIB_PATH)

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
            ctypes.POINTER(ctypes.c_double),
            ctypes.POINTER(ctypes.c_double),
            ctypes.POINTER(ctypes.c_double),
        ]
        lib.z29_score_bigram_batch.restype = ctypes.c_int32

        _LIB = lib
        return _LIB
    except Exception as exc:
        logger.debug(f"Failed to load native_engine.dylib: {exc}")
        return None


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
    if lib is None or num_offsets <= 0:
        return None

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


def native_score_z29_batch(
    seqs_flat: bytes,
    seq_len: int,
    num_candidates: int,
    unigram_flat: Sequence[float],
    bigram_flat: Sequence[float],
) -> Optional[list[float]]:
    """Score num_candidates contiguous Z29 sequences in C99."""
    lib = _load_native_lib()
    if lib is None or num_candidates <= 0:
        return None

    s_arr = (ctypes.c_uint8 * max(1, len(seqs_flat))).from_buffer_copy(seqs_flat) if seqs_flat else (ctypes.c_uint8 * 1)(0)
    u_arr = (ctypes.c_double * 29)(*unigram_flat)
    b_arr = (ctypes.c_double * 841)(*bigram_flat)
    out_arr = (ctypes.c_double * num_candidates)()

    rc = lib.z29_score_bigram_batch(
        s_arr,
        ctypes.c_size_t(seq_len),
        ctypes.c_size_t(num_candidates),
        u_arr,
        b_arr,
        out_arr,
    )
    if rc != 0:
        return None
    return list(out_arr)
