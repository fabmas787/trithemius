"""
Native JPEG DCT Steganalysis Suite (Pure-Python SOF0 Codec + Optional Lazy libjpeg C Bridge):
- Baseline SOF0 JPEG parser supporting DQT (8/16-bit), DHT, DRI/RSTm restart markers,
  grayscale and YCbCr (4:4:4, 4:2:2, 4:2:0) sampling, byte-stuffing (0xFF 0x00),
  and explicit SOF2 routing (lazy libjpeg bridge or UnsupportedJpegModeError)
- Minimal self-contained grayscale baseline JPEG encoder (zero Pillow/scipy dependencies)
- Fridrich, Goljan & Hogea (2002) OutGuess 0.2 4-px-crop self-calibrating blockiness beta_hat,
  Dual Histograms, and inter-block AC co-occurrence disparity
- Westfeld-Pfitzmann PoV chi^2 (tagged JSteg / OutGuess 0.1)
- F5 zero-shrinkage calibrated excess test
- Text whitespace / Unicode zero-width / CRLF-LF steganography channel extractor.

Pure ciphers/ module (zero imports from agents/ or workstation/).
"""

from __future__ import annotations

import ctypes
import functools
import os
from pathlib import Path
import subprocess
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]

from ciphers.container import _chi2_sf, shannon_entropy_bytes


def _require_numpy(fn_name: str) -> Any:
    """Return numpy module or raise a clear ImportError when numpy is unavailable."""
    if np is None:
        raise ImportError(f"numpy is required for {fn_name}")
    return np


class UnsupportedJpegModeError(ValueError):
    """Raised when encountering non-baseline JPEG (e.g., SOF2 progressive) without native libjpeg."""


# Standard JPEG zigzag scan order mapping zigzag idx -> natural row-major idx in 8x8 block
_ZIGZAG: Tuple[int, ...] = (
    0, 1, 8, 16, 9, 2, 3, 10,
    17, 24, 32, 25, 18, 11, 4, 5,
    12, 19, 26, 33, 40, 48, 41, 34,
    27, 20, 13, 6, 7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36,
    29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46,
    53, 60, 61, 54, 47, 55, 62, 63,
)

# ITU-T T.81 Annex K.1 standard luminance quantization table (natural 8x8 order)
_STD_LUMA_QTABLE_ROWS: Tuple[Tuple[int, ...], ...] = (
    (16, 11, 10, 16, 24, 40, 51, 61),
    (12, 12, 14, 19, 26, 58, 60, 55),
    (14, 13, 16, 24, 40, 57, 69, 56),
    (14, 17, 22, 29, 51, 87, 80, 62),
    (18, 22, 37, 56, 68, 109, 103, 77),
    (24, 35, 55, 64, 81, 104, 113, 92),
    (49, 64, 78, 87, 103, 121, 120, 101),
    (72, 92, 95, 98, 112, 100, 103, 99),
)
_STD_LUMA_QTABLE = np.array(_STD_LUMA_QTABLE_ROWS, dtype=np.int64) if np is not None else _STD_LUMA_QTABLE_ROWS

# ITU-T T.81 Annex K.3 luminance DC Huffman specification
_STD_DC_LUM_BITS: Tuple[int, ...] = (0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0)
_STD_DC_LUM_VALS: Tuple[int, ...] = tuple(range(12))

# ITU-T T.81 Annex K.5 luminance AC Huffman specification
_STD_AC_LUM_BITS: Tuple[int, ...] = (0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125)
_STD_AC_LUM_VALS: Tuple[int, ...] = (
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12,
    0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
    0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08,
    0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0,
    0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0A, 0x16,
    0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2A, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39,
    0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
    0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79,
    0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
    0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6,
    0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5,
    0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4,
    0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE1, 0xE2,
    0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA,
    0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
    0xF9, 0xFA,
)

_THIS_DIR = Path(__file__).resolve().parent
_NATIVE_SRC = _THIS_DIR / "stego_dct_native.c"
_NATIVE_DYLIB = _THIS_DIR / "stego_dct_native.dylib"
_NATIVE_LIB: Optional[ctypes.CDLL] = None
_NATIVE_TRIED = False


def _scale_qtable(quality: int) -> np.ndarray:
    _require_numpy("_scale_qtable")
    q = max(1, min(100, int(quality)))
    scale = (5000 // q) if q < 50 else (200 - 2 * q)
    scaled = np.floor((_STD_LUMA_QTABLE * scale + 50) / 100).astype(np.int64)
    return np.clip(scaled, 1, 255)


@functools.lru_cache(maxsize=1)
def _dct_basis_1d() -> np.ndarray:
    """Orthonormal 8-point Type-II DCT transform matrix C."""
    _require_numpy("_dct_basis_1d")
    n = np.arange(8, dtype=np.float64)[None, :]
    k = np.arange(8, dtype=np.float64)[:, None]
    c = np.cos(np.pi * (2.0 * n + 1.0) * k / 16.0)
    c[0, :] *= 1.0 / np.sqrt(8.0)
    c[1:, :] *= 0.5
    return c


def _fdct_2d_blocks(img_u8: np.ndarray, qtable: np.ndarray) -> np.ndarray:
    """Compute quantized 8x8 DCT blocks (nb_h, nb_w, 8, 8) from spatial uint8 luminance."""
    _require_numpy("_fdct_2d_blocks")
    h, w = img_u8.shape
    nb_h, nb_w = h // 8, w // 8
    trimmed = img_u8[: nb_h * 8, : nb_w * 8].astype(np.float64) - 128.0
    blocks = trimmed.reshape(nb_h, 8, nb_w, 8).transpose(0, 2, 1, 3)  # (nb_h, nb_w, 8, 8)
    c = _dct_basis_1d()
    dct = np.einsum("iu,abuv,jv->abij", c, blocks, c, optimize=True)
    return np.rint(dct / qtable.astype(np.float64)[None, None, :, :]).astype(np.int64)


def _idct_2d_blocks(blocks: np.ndarray, qtable: np.ndarray, height: int, width: int) -> np.ndarray:
    """Reconstruct uint8 spatial luminance g in [0, 255]^(height x width) via exact 2D IDCT."""
    _require_numpy("_idct_2d_blocks")
    c = _dct_basis_1d()
    deq = blocks.astype(np.float64) * qtable.astype(np.float64)[None, None, :, :]
    spatial = np.einsum("ui,abuv,vj->abij", c, deq, c, optimize=True) + 128.0
    nb_h, nb_w = blocks.shape[0], blocks.shape[1]
    full = spatial.transpose(0, 2, 1, 3).reshape(nb_h * 8, nb_w * 8)
    return np.clip(np.rint(full[:height, :width]), 0, 255).astype(np.uint8)


def _build_huffman_encode_table(bits: Sequence[int], vals: Sequence[int]) -> Dict[int, Tuple[int, int]]:
    table: Dict[int, Tuple[int, int]] = {}
    code = 0
    idx = 0
    for length in range(1, 17):
        cnt = bits[length - 1]
        for _ in range(cnt):
            table[vals[idx]] = (code, length)
            idx += 1
            code += 1
        code <<= 1
    return table


def _build_huffman_decode_table(bits: Sequence[int], vals: Sequence[int]) -> Dict[Tuple[int, int], int]:
    """Return canonical {(bit_len, code): symbol} lookup."""
    table: Dict[Tuple[int, int], int] = {}
    code = 0
    idx = 0
    for length in range(1, 17):
        cnt = bits[length - 1]
        for _ in range(cnt):
            table[(length, code)] = vals[idx]
            idx += 1
            code += 1
        code <<= 1
    return table


def _encode_category_bits(val: int) -> Tuple[int, int]:
    if val == 0:
        return 0, 0
    abs_v = -val if val < 0 else val
    ssss = abs_v.bit_length()
    bits = val if val > 0 else ((1 << ssss) - 1 + val)
    return ssss, bits


def _decode_category_bits(bits: int, ssss: int) -> int:
    if ssss == 0:
        return 0
    if bits >= (1 << (ssss - 1)):
        return bits
    return bits - (1 << ssss) + 1


class _JpegBitWriter:
    def __init__(self) -> None:
        self.buf = bytearray()
        self.cur = 0
        self.cnt = 0

    def write_bits(self, code: int, length: int) -> None:
        for shift in range(length - 1, -1, -1):
            self.cur = (self.cur << 1) | ((code >> shift) & 1)
            self.cnt += 1
            if self.cnt == 8:
                self._emit_byte(self.cur)
                self.cur = 0
                self.cnt = 0

    def _emit_byte(self, byte_val: int) -> None:
        self.buf.append(byte_val)
        if byte_val == 0xFF:
            self.buf.append(0x00)

    def align_byte(self, restart_marker: Optional[int] = None) -> None:
        if self.cnt > 0:
            pad = 8 - self.cnt
            self.write_bits((1 << pad) - 1, pad)
        if restart_marker is not None:
            self.buf.append(0xFF)
            self.buf.append(restart_marker)


class _JpegBitReader:
    def __init__(self, data: bytes, pos: int) -> None:
        self.data = data
        self.n = len(data)
        self.pos = pos
        self.cur = 0
        self.cnt = 0
        self.marker_seen: Optional[int] = None

    def _next_entropy_byte(self) -> int:
        while self.pos < self.n:
            b = self.data[self.pos]
            self.pos += 1
            if b != 0xFF:
                return b
            while self.pos < self.n and self.data[self.pos] == 0xFF:
                self.pos += 1
            if self.pos >= self.n:
                return 0
            b2 = self.data[self.pos]
            self.pos += 1
            if b2 == 0x00:
                return 0xFF
            self.marker_seen = b2
            return 0
        return 0

    def read_bit(self) -> int:
        if self.cnt == 0:
            self.cur = self._next_entropy_byte()
            self.cnt = 8
        self.cnt -= 1
        return (self.cur >> self.cnt) & 1

    def read_bits(self, length: int) -> int:
        val = 0
        for _ in range(length):
            val = (val << 1) | self.read_bit()
        return val

    def decode_huffman(self, table: Dict[Tuple[int, int], int]) -> int:
        code = 0
        for length in range(1, 17):
            code = (code << 1) | self.read_bit()
            sym = table.get((length, code))
            if sym is not None:
                return sym
        raise ValueError("Invalid Huffman bit sequence in JPEG scan")

    def consume_restart(self, expected_rst_mod: int) -> None:
        self.cnt = 0
        if self.marker_seen is not None:
            self.marker_seen = None
            return
        while self.pos < self.n:
            if self.data[self.pos] == 0xFF:
                while self.pos < self.n and self.data[self.pos] == 0xFF:
                    self.pos += 1
                if self.pos < self.n and 0xD0 <= self.data[self.pos] <= 0xD7:
                    self.pos += 1
                    return
                if self.pos < self.n and self.data[self.pos] == 0x00:
                    self.pos += 1
                    continue
                break
            else:
                break


def encode_minimal_baseline_jpeg(
    luma_u8: Optional[np.ndarray] = None,
    qtable: Optional[np.ndarray] = None,
    quality: int = 75,
    quantized_blocks: Optional[np.ndarray] = None,
    height: Optional[int] = None,
    width: Optional[int] = None,
    restart_interval: int = 0,
) -> bytes:
    """
    Minimal zero-Pillow pure-Python grayscale baseline (SOF0) JPEG encoder.
    Can encode from spatial uint8 luma_u8 OR directly from pre-quantized DCT blocks
    (allowing lossless serialization of JSteg / F5 / OutGuess 0.2 DCT fixtures).
    """
    _require_numpy("encode_minimal_baseline_jpeg")
    qt = np.asarray(qtable, dtype=np.int64) if qtable is not None else _scale_qtable(quality)
    if qt.shape != (8, 8):
        raise ValueError(f"Expected 8x8 quantization table, got {qt.shape}")

    if quantized_blocks is not None:
        blocks = np.asarray(quantized_blocks, dtype=np.int64)
        nb_h, nb_w = blocks.shape[0], blocks.shape[1]
        h = int(height) if height is not None else nb_h * 8
        w = int(width) if width is not None else nb_w * 8
    elif luma_u8 is not None:
        img = np.asarray(luma_u8, dtype=np.uint8)
        if img.ndim != 2:
            raise ValueError("luma_u8 must be a 2D grayscale array")
        orig_h, orig_w = img.shape
        pad_h = ((orig_h + 7) // 8) * 8
        pad_w = ((orig_w + 7) // 8) * 8
        if pad_h != orig_h or pad_w != orig_w:
            padded = np.pad(img, ((0, pad_h - orig_h), (0, pad_w - orig_w)), mode="edge")
        else:
            padded = img
        blocks = _fdct_2d_blocks(padded, qt)
        nb_h, nb_w = blocks.shape[0], blocks.shape[1]
        h = int(height) if height is not None else orig_h
        w = int(width) if width is not None else orig_w
    else:
        raise ValueError("Provide either luma_u8 or quantized_blocks")

    dc_enc = _build_huffman_encode_table(_STD_DC_LUM_BITS, _STD_DC_LUM_VALS)
    ac_enc = _build_huffman_encode_table(_STD_AC_LUM_BITS, _STD_AC_LUM_VALS)

    out = bytearray()
    out.extend(b"\xFF\xD8")  # SOI

    # DQT (0xFF 0xDB, 8-bit)
    qt_flat = qt.ravel()
    qt_zz = bytes(int(qt_flat[idx]) & 0xFF for idx in _ZIGZAG)
    out.extend(b"\xFF\xDB" + (2 + 1 + 64).to_bytes(2, "big") + b"\x00" + qt_zz)

    # SOF0 (0xFF 0xC0, grayscale 1 component)
    sof = bytearray([8])
    sof.extend(h.to_bytes(2, "big"))
    sof.extend(w.to_bytes(2, "big"))
    sof.extend(b"\x01\x01\x11\x00")
    out.extend(b"\xFF\xC0" + (2 + len(sof)).to_bytes(2, "big") + sof)

    # Optional DRI (0xFF 0xDD)
    if restart_interval > 0:
        out.extend(b"\xFF\xDD\x00\x04" + int(restart_interval).to_bytes(2, "big"))

    # DHT DC0 (0x00) + AC0 (0x10)
    for ht_info, bits_t, vals_t in (
        (0x00, _STD_DC_LUM_BITS, _STD_DC_LUM_VALS),
        (0x10, _STD_AC_LUM_BITS, _STD_AC_LUM_VALS),
    ):
        seg = bytes([ht_info]) + bytes(bits_t) + bytes(vals_t)
        out.extend(b"\xFF\xC4" + (2 + len(seg)).to_bytes(2, "big") + seg)

    # SOS (0xFF 0xDA)
    out.extend(b"\xFF\xDA\x00\x08\x01\x01\x00\x00\x3F\x00")

    bw = _JpegBitWriter()
    prev_dc = 0
    mcu_idx = 0
    rst_num = 0
    for by in range(nb_h):
        for bx in range(nb_w):
            if restart_interval > 0 and mcu_idx > 0 and (mcu_idx % restart_interval == 0):
                bw.align_byte(restart_marker=0xD0 + (rst_num % 8))
                prev_dc = 0
                rst_num += 1

            blk_flat = blocks[by, bx].ravel()
            zz = [int(blk_flat[z]) for z in _ZIGZAG]

            diff = zz[0] - prev_dc
            prev_dc = zz[0]
            ssss, bits = _encode_category_bits(diff)
            code, clen = dc_enc[ssss]
            bw.write_bits(code, clen)
            if ssss > 0:
                bw.write_bits(bits, ssss)

            # AC run-length encoding
            last_nz = 63
            while last_nz > 0 and zz[last_nz] == 0:
                last_nz -= 1
            k = 1
            while k <= last_nz:
                zeros = 0
                while k <= last_nz and zz[k] == 0:
                    zeros += 1
                    k += 1
                while zeros >= 16:
                    c_zrl, l_zrl = ac_enc[0xF0]
                    bw.write_bits(c_zrl, l_zrl)
                    zeros -= 16
                ac_val = zz[k]
                a_ssss, a_bits = _encode_category_bits(ac_val)
                rs = (zeros << 4) | a_ssss
                c_ac, l_ac = ac_enc[rs]
                bw.write_bits(c_ac, l_ac)
                bw.write_bits(a_bits, a_ssss)
                k += 1
            if last_nz < 63:
                c_eob, l_eob = ac_enc[0x00]
                bw.write_bits(c_eob, l_eob)

            mcu_idx += 1

    bw.align_byte(restart_marker=None)
    out.extend(bw.buf)
    out.extend(b"\xFF\xD9")  # EOI
    return bytes(out)


_NATIVE_LOCK = threading.Lock()


def _load_native_stego_lib() -> Optional[ctypes.CDLL]:
    """Lazily compile/load optional libjpeg C99 bridge if headers and libjpeg exist."""
    global _NATIVE_LIB, _NATIVE_TRIED
    if os.environ.get("TRITHEMIUS_NO_NATIVE", "") in ("1", "true", "TRUE"):
        return None
    if _NATIVE_LIB is not None:
        return _NATIVE_LIB
    if _NATIVE_TRIED:
        return None

    with _NATIVE_LOCK:
        if _NATIVE_LIB is not None:
            return _NATIVE_LIB
        if _NATIVE_TRIED:
            return None
        try:
            if not _NATIVE_SRC.is_file():
                return None

            needs_build = not _NATIVE_DYLIB.is_file() or (_NATIVE_SRC.stat().st_mtime > _NATIVE_DYLIB.stat().st_mtime)
            if needs_build:
                inc_flags: List[str] = []
                lib_flags: List[str] = []
                for prefix in ("/opt/homebrew", "/usr/local"):
                    if Path(f"{prefix}/include/jpeglib.h").is_file():
                        inc_flags.append(f"-I{prefix}/include")
                        lib_flags.append(f"-L{prefix}/lib")
                        break
                tmp = _THIS_DIR / f".stego_dct_native.{os.getpid()}.{threading.get_ident()}.tmp.dylib"
                cmd = [
                    "clang",
                    "-O3",
                    "-fPIC",
                    "-shared",
                    *inc_flags,
                    *lib_flags,
                    "-ljpeg",
                    "-o",
                    str(tmp),
                    str(_NATIVE_SRC),
                ]
                try:
                    subprocess.run(cmd, capture_output=True, text=True, check=True)
                    if tmp.is_file():
                        tmp.replace(_NATIVE_DYLIB)
                except Exception:
                    if tmp.is_file():
                        try:
                            tmp.unlink()
                        except OSError:
                            pass
                    return None

            lib = ctypes.CDLL(str(_NATIVE_DYLIB))
            lib.stego_read_jpeg_luma.argtypes = [
                ctypes.c_char_p,
                ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_int),
                ctypes.POINTER(ctypes.c_int),
                ctypes.POINTER(ctypes.c_int),
                ctypes.POINTER(ctypes.c_int),
                ctypes.POINTER(ctypes.c_int),
                ctypes.POINTER(ctypes.POINTER(ctypes.c_int16)),
                ctypes.POINTER(ctypes.c_uint16),
            ]
            lib.stego_read_jpeg_luma.restype = ctypes.c_int
            lib.stego_free.argtypes = [ctypes.c_void_p]
            lib.stego_free.restype = None
            _NATIVE_LIB = lib
            return _NATIVE_LIB
        except Exception:
            return None
        finally:
            _NATIVE_TRIED = True


def _read_jpeg_bytes(filepath_or_bytes: Union[str, Path, bytes, bytearray]) -> bytes:
    if isinstance(filepath_or_bytes, (bytes, bytearray)):
        return bytes(filepath_or_bytes)
    return Path(filepath_or_bytes).read_bytes()


def _extract_dct_native(raw: bytes) -> Optional[Dict[str, Any]]:
    lib = _load_native_stego_lib()
    if lib is None:
        return None
    w = ctypes.c_int(0)
    h = ctypes.c_int(0)
    bh = ctypes.c_int(0)
    bw = ctypes.c_int(0)
    prog = ctypes.c_int(0)
    blocks_ptr = ctypes.POINTER(ctypes.c_int16)()
    qt_buf = (ctypes.c_uint16 * 64)()

    rc = lib.stego_read_jpeg_luma(
        raw,
        len(raw),
        ctypes.byref(w),
        ctypes.byref(h),
        ctypes.byref(bh),
        ctypes.byref(bw),
        ctypes.byref(prog),
        ctypes.byref(blocks_ptr),
        qt_buf,
    )
    if rc != 0 or not blocks_ptr:
        return None
    try:
        total = int(bh.value) * int(bw.value) * 64
        arr = np.ctypeslib.as_array(blocks_ptr, shape=(total,)).copy().astype(np.int64)
        blocks = arr.reshape(int(bh.value), int(bw.value), 8, 8)
        qtable = np.array([int(qt_buf[i]) for i in range(64)], dtype=np.int64).reshape(8, 8)
        return {
            "width": int(w.value),
            "height": int(h.value),
            "progressive": bool(prog.value),
            "blocks": blocks,
            "qtable": qtable,
            "backend": "libjpeg_native",
        }
    finally:
        lib.stego_free(blocks_ptr)


def _decode_block_pure_python(
    br: _JpegBitReader,
    dc_tbl: Dict[Tuple[int, int], int],
    ac_tbl: Dict[Tuple[int, int], int],
    prev_dc: int,
) -> Tuple[np.ndarray, int]:
    zz = [0] * 64
    ssss = br.decode_huffman(dc_tbl)
    diff = _decode_category_bits(br.read_bits(ssss), ssss) if ssss > 0 else 0
    dc_val = prev_dc + diff
    zz[0] = dc_val

    k = 1
    while k < 64:
        rs = br.decode_huffman(ac_tbl)
        if rs == 0x00:
            break
        if rs == 0xF0:
            k += 16
            continue
        run = rs >> 4
        size = rs & 0x0F
        k += run
        if k >= 64:
            break
        zz[k] = _decode_category_bits(br.read_bits(size), size) if size > 0 else 0
        k += 1

    blk_flat = [0] * 64
    for z_idx, nat_idx in enumerate(_ZIGZAG):
        blk_flat[nat_idx] = zz[z_idx]
    return np.array(blk_flat, dtype=np.int64).reshape(8, 8), dc_val


def extract_jpeg_dct_coeffs_pure_python(raw: bytes) -> Dict[str, Any]:
    """
    Pure-Python JPEG baseline (SOF0) DCT extractor supporting:
    DQT (8/16-bit), DHT, DRI/RSTm, grayscale and YCbCr (4:4:4, 4:2:2, 4:2:0).
    Explicitly raises UnsupportedJpegModeError for SOF2 progressive or non-baseline frames.
    """
    _require_numpy("extract_jpeg_dct_coeffs_pure_python")
    n = len(raw)
    if n < 4 or raw[0:2] != b"\xFF\xD8":
        raise ValueError("Input bytes do not begin with JPEG SOI marker (0xFF 0xD8)")

    pos = 2
    qtables: Dict[int, np.ndarray] = {}
    dc_tables: Dict[int, Dict[Tuple[int, int], int]] = {}
    ac_tables: Dict[int, Dict[Tuple[int, int], int]] = {}
    restart_interval = 0
    width = height = 0
    comps: List[Tuple[int, int, int, int]] = []  # (comp_id, h_samp, v_samp, qt_id)
    sof_seen = False

    while pos < n:
        while pos < n and raw[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = raw[pos]
        pos += 1
        if marker == 0xD9:  # EOI
            break
        if marker == 0x00 or (0xD0 <= marker <= 0xD7) or marker == 0x01 or marker == 0xD8:
            continue
        if pos + 2 > n:
            raise ValueError("Truncated JPEG marker segment")
        seg_len = int.from_bytes(raw[pos : pos + 2], "big")
        seg_start = pos + 2
        seg_end = pos + seg_len
        if seg_end > n or seg_len < 2:
            raise ValueError(f"Invalid JPEG marker 0x{marker:02X} length")

        if marker == 0xDB:  # DQT
            cur = seg_start
            while cur < seg_end:
                info = raw[cur]
                cur += 1
                pq = (info >> 4) & 0x0F
                tq = info & 0x0F
                if tq > 3:
                    raise ValueError(f"Invalid DQT table ID {tq}")
                vals_nat = [0] * 64
                if pq == 0:
                    if cur + 64 > seg_end:
                        raise ValueError("Truncated 8-bit DQT segment")
                    for z in range(64):
                        vals_nat[_ZIGZAG[z]] = raw[cur + z]
                    cur += 64
                elif pq == 1:
                    if cur + 128 > seg_end:
                        raise ValueError("Truncated 16-bit DQT segment")
                    for z in range(64):
                        vals_nat[_ZIGZAG[z]] = int.from_bytes(raw[cur + 2 * z : cur + 2 * z + 2], "big")
                    cur += 128
                else:
                    raise ValueError(f"Unsupported DQT precision flag {pq}")
                if any(v == 0 for v in vals_nat):
                    raise ValueError(f"Invalid zero quantization step in DQT table {tq}")
                qtables[tq] = np.array(vals_nat, dtype=np.int64).reshape(8, 8)

        elif marker == 0xC4:  # DHT
            cur = seg_start
            while cur < seg_end:
                if cur + 17 > seg_end:
                    raise ValueError("Truncated DHT segment header")
                info = raw[cur]
                cur += 1
                tc = (info >> 4) & 0x0F
                th = info & 0x0F
                if tc not in (0, 1) or th > 3:
                    raise ValueError(f"Invalid DHT table class/ID ({tc}, {th})")
                bits = list(raw[cur : cur + 16])
                cur += 16
                tot_syms = sum(bits)
                if tot_syms > 256 or cur + tot_syms > seg_end:
                    raise ValueError("Truncated or oversized DHT symbol table")
                syms = list(raw[cur : cur + tot_syms])
                cur += tot_syms
                ht = _build_huffman_decode_table(bits, syms)
                if tc == 0:
                    dc_tables[th] = ht
                else:
                    ac_tables[th] = ht

        elif marker == 0xDD:  # DRI
            if seg_len < 4:
                raise ValueError("Truncated DRI segment")
            restart_interval = int.from_bytes(raw[seg_start : seg_start + 2], "big")

        elif marker == 0xC2:  # SOF2 Progressive
            raise UnsupportedJpegModeError(
                "Progressive JPEG (SOF2) requires the optional libjpeg native bridge (enable native or remove TRITHEMIUS_NO_NATIVE)."
            )

        elif 0xC1 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            raise UnsupportedJpegModeError(f"Non-baseline JPEG frame marker 0x{marker:02X} is not supported in pure-Python mode.")

        elif marker == 0xC0:  # SOF0 Baseline
            if seg_start + 6 > seg_end:
                raise ValueError("Truncated SOF0 header")
            sof_seen = True
            precision = raw[seg_start]
            if precision != 8:
                raise UnsupportedJpegModeError(f"Only 8-bit baseline JPEG is supported (got {precision}-bit)")
            height = int.from_bytes(raw[seg_start + 1 : seg_start + 3], "big")
            width = int.from_bytes(raw[seg_start + 3 : seg_start + 5], "big")
            ncomp = raw[seg_start + 5]
            if width <= 0 or height <= 0 or ncomp < 1:
                raise ValueError("Invalid SOF0 dimensions or component count")
            cur = seg_start + 6
            if cur + 3 * ncomp > seg_end:
                raise ValueError("Truncated SOF0 component table")
            comps = []
            seen_cids = set()
            for _ in range(ncomp):
                cid = raw[cur]
                hv = raw[cur + 1]
                qtid = raw[cur + 2]
                h_samp = (hv >> 4) & 0x0F
                v_samp = hv & 0x0F
                if cid in seen_cids or not (1 <= h_samp <= 4) or not (1 <= v_samp <= 4):
                    raise ValueError(f"Invalid SOF0 component sampling ({cid}: {h_samp}x{v_samp})")
                seen_cids.add(cid)
                comps.append((cid, h_samp, v_samp, qtid))
                cur += 3

        elif marker == 0xDA:  # SOS
            if not sof_seen or not comps:
                raise ValueError("SOS encountered before SOF0")
            if seg_start + 1 > seg_end:
                raise ValueError("Truncated SOS header")
            ns = raw[seg_start]
            cur = seg_start + 1
            if ns < 1 or cur + 2 * ns > seg_end:
                raise ValueError("Invalid or truncated SOS component selectors")
            scan_tbls: Dict[int, Tuple[int, int]] = {}
            scan_order: List[int] = []
            comp_by_id = {c[0]: c for c in comps}
            for _ in range(ns):
                cs = raw[cur]
                td_ta = raw[cur + 1]
                if cs not in comp_by_id:
                    raise ValueError(f"SOS references unknown component ID {cs}")
                scan_tbls[cs] = ((td_ta >> 4) & 0x0F, td_ta & 0x0F)
                scan_order.append(cs)
                cur += 2

            max_h = max(c[1] for c in comps)
            max_v = max(c[2] for c in comps)
            luma_bh = (height + 7) // 8
            luma_bw = (width + 7) // 8
            scan_comps = [comp_by_id[cid] for cid in scan_order]
            y_cid, y_h, y_v, y_qt = comps[0]
            if len(scan_comps) == 1:
                c_only = scan_comps[0]
                mcu_w = (width * c_only[1] + 8 * max_h - 1) // (8 * max_h)
                mcu_h = (height * c_only[2] + 8 * max_v - 1) // (8 * max_v)
                y_blocks = np.zeros((max(mcu_h, luma_bh), max(mcu_w, luma_bw), 8, 8), dtype=np.int64)
            else:
                mcu_w = (width + 8 * max_h - 1) // (8 * max_h)
                mcu_h = (height + 8 * max_v - 1) // (8 * max_v)
                y_blocks = np.zeros((mcu_h * y_v, mcu_w * y_h, 8, 8), dtype=np.int64)
            prev_dc = {c[0]: 0 for c in comps}
            br = _JpegBitReader(raw, seg_end)

            mcu_idx = 0
            rst_idx = 0
            for cid, _, _, _ in scan_comps:
                td, ta = scan_tbls[cid]
                if td not in dc_tables or ta not in ac_tables:
                    raise ValueError(f"Missing Huffman table for component {cid} (DC={td}, AC={ta})")
            for my in range(mcu_h):
                for mx in range(mcu_w):
                    if restart_interval > 0 and mcu_idx > 0 and (mcu_idx % restart_interval == 0):
                        br.consume_restart(rst_idx % 8)
                        for cid_k in prev_dc:
                            prev_dc[cid_k] = 0
                        rst_idx += 1

                    for cid, ch, cv, _ in scan_comps:
                        td, ta = scan_tbls[cid]
                        dc_tbl = dc_tables[td]
                        ac_tbl = ac_tables[ta]
                        # Non-interleaved scan has 1x1 block per MCU; interleaved uses (cv, ch)
                        reps_v = cv if len(scan_comps) > 1 else 1
                        reps_h = ch if len(scan_comps) > 1 else 1
                        for vy in range(reps_v):
                            for vx in range(reps_h):
                                blk, new_dc = _decode_block_pure_python(br, dc_tbl, ac_tbl, prev_dc[cid])
                                prev_dc[cid] = new_dc
                                if cid == y_cid:
                                    y_blocks[my * reps_v + vy, mx * reps_h + vx] = blk
                    mcu_idx += 1

            qt = qtables.get(y_qt, _STD_LUMA_QTABLE)
            return {
                "width": width,
                "height": height,
                "progressive": False,
                "blocks": y_blocks[:luma_bh, :luma_bw],
                "qtable": qt,
                "backend": "pure_python_sof0",
            }

        pos = seg_end

    raise ValueError("No SOS scan segment found in JPEG data")


def extract_jpeg_dct_coeffs(
    filepath_or_bytes: Union[str, Path, bytes, bytearray],
    prefer_native: bool = True,
) -> Dict[str, Any]:
    """
    Extract quantized luminance DCT coefficients (nb_h, nb_w, 8, 8) and 8x8 DQT table.
    Automatically detects SOF2 progressive JPEGs and routes to lazy libjpeg bridge if available,
    otherwise raises UnsupportedJpegModeError cleanly.
    """
    _require_numpy("extract_jpeg_dct_coeffs")
    raw = _read_jpeg_bytes(filepath_or_bytes)
    if prefer_native:
        native_res = _extract_dct_native(raw)
        if native_res is not None:
            return native_res
    return extract_jpeg_dct_coeffs_pure_python(raw)


def _compute_blockiness_b(img_u8: np.ndarray) -> int:
    """Exact 0-indexed Fridrich 2002 8x8 boundary spatial blockiness B(g) over uint8 pixels."""
    m, n = img_u8.shape
    g = img_u8.astype(np.int64)
    total = 0
    if m >= 9:
        ks = np.arange(1, (m - 1) // 8 + 1) * 8
        total += int(np.abs(g[ks - 1, :] - g[ks, :]).sum())
    if n >= 9:
        ls = np.arange(1, (n - 1) // 8 + 1) * 8
        total += int(np.abs(g[:, ls - 1] - g[:, ls]).sum())
    return total


def embed_outguess02_simulated(
    blocks: np.ndarray,
    payload_fraction: float = 1.0,
    seed: int = 3301,
) -> np.ndarray:
    """
    Simulate 2-pass OutGuess 0.2 DCT embedding on luminance AC coefficients:
    - Excludes DC (0,0) and values in {0, 1}.
    - Flips parities inside closed integer pairs (c ^ 1) in up to 48% * payload_fraction
      of eligible AC coefficients, then restores the first-order AC histogram on remaining
      untouched eligible coefficients via pass-2 counter-flips.
    """
    _require_numpy("embed_outguess02_simulated")
    out = blocks.copy()
    nb_h, nb_w = out.shape[0], out.shape[1]

    flat_all = out.reshape(-1, 64)
    eligible_coords: List[Tuple[int, int]] = []
    for b_idx in range(len(flat_all)):
        for c_idx in range(1, 64):
            val = int(flat_all[b_idx, c_idx])
            if val not in (0, 1):
                eligible_coords.append((b_idx, c_idx))

    n_elig = len(eligible_coords)
    if n_elig < 4 or payload_fraction <= 0.0:
        return out

    rng = np.random.default_rng(seed)
    perm = rng.permutation(n_elig)
    # 2-pass histogram correction reserves ~half the eligible pool as balance reserve
    embed_cap = max(1, min(int(0.45 * payload_fraction * n_elig), n_elig // 2))

    # Track net imbalance per unordered LSB pair (base = v & ~1):
    # +1 means base -> base+1, -1 means base+1 -> base.
    net_deltas: Dict[int, int] = {}
    for p_i in perm[:embed_cap]:
        b_idx, c_idx = eligible_coords[int(p_i)]
        v = int(flat_all[b_idx, c_idx])
        target_bit = int(rng.integers(0, 2))
        if (v & 1) != target_bit:
            v_new = v ^ 1
            flat_all[b_idx, c_idx] = v_new
            base = v & ~1
            net_deltas[base] = net_deltas.get(base, 0) + (1 if v == base else -1)

    # Index remaining untouched pool by value for Pass-2 exact histogram restoration
    pools: Dict[int, List[Tuple[int, int]]] = {}
    for p_i in perm[embed_cap:]:
        coord = eligible_coords[int(p_i)]
        v = int(flat_all[coord[0], coord[1]])
        pools.setdefault(v, []).append(coord)

    for base, net in net_deltas.items():
        if net == 0:
            continue
        if net > 0:
            # Excess moved base -> base+1; compensate by flipping base+1 -> base
            v_from, v_to, count = base + 1, base, net
        else:
            # Excess moved base+1 -> base; compensate by flipping base -> base+1
            v_from, v_to, count = base, base + 1, -net
        avail = pools.get(v_from, [])
        take = min(count, len(avail))
        for _ in range(take):
            b_idx, c_idx = avail.pop()
            flat_all[b_idx, c_idx] = v_to

    return out.reshape(nb_h, nb_w, 8, 8)


def _dual_histogram_disparity(b_sus: np.ndarray, b_cal: np.ndarray) -> float:
    """Compute Fridrich Dual Histogram L1 distance across low-frequency AC modes and d in {-2,-1,1,2}."""
    disp = 0.0
    n_sus = max(1, b_sus.shape[0] * b_sus.shape[1])
    n_cal = max(1, b_cal.shape[0] * b_cal.shape[1])
    for u, v in ((0, 1), (1, 0), (1, 1), (0, 2), (2, 0), (1, 2), (2, 1)):
        s_uv = b_sus[:, :, u, v].ravel()
        c_uv = b_cal[:, :, u, v].ravel()
        for d in (-2, -1, 1, 2):
            p_s = float((s_uv == d).sum()) / n_sus
            p_c = float((c_uv == d).sum()) / n_cal
            disp += abs(p_s - p_c)
    return round(disp, 6)


def _interblock_cooccurrence_disparity(b_sus: np.ndarray, b_cal: np.ndarray) -> float:
    """Disparity of adjacent-block horizontal AC sign/magnitude parity correlation."""
    def _corr(b: np.ndarray) -> float:
        if b.shape[1] < 2:
            return 0.0
        a1 = b[:, :-1, 0, 1] & 1
        a2 = b[:, 1:, 0, 1] & 1
        return float((a1 == a2).mean())

    return round(abs(_corr(b_sus) - _corr(b_cal)), 6)


def fridrich_outguess02_blockiness(
    filepath_or_bytes: Union[str, Path, bytes, bytearray],
    seed: int = 3301,
    prefer_native: bool = True,
) -> Dict[str, Any]:
    """
    Fridrich, Goljan & Hogea (2002) self-calibrating OutGuess 0.2 detector:
    - Reconstructs uint8 spatial luminance g via exact 2D IDCT
    - Measures 0-indexed (8k-1, 8k) blockiness B_s(0) and 2-pass re-embedded B_s(1) -> S
    - Crops g[4:M-4, 4:N-4], recompresses with exact original DQT -> calibrated cover J_cal
    - Computes S_0 (clean slope) and S_1 (maximally stegoed calibrated slope) -> beta_hat = (S_0 - S) / (S_0 - S_1)
    - Reports dual-histogram disparity, inter-block AC co-occurrence disparity, and small-image guard.
    """
    _require_numpy("fridrich_outguess02_blockiness")
    dct = extract_jpeg_dct_coeffs(filepath_or_bytes, prefer_native=prefer_native)
    blocks = dct["blocks"]
    qtable = dct["qtable"]
    h, w = dct["height"], dct["width"]

    g_sus = _idct_2d_blocks(blocks, qtable, h, w)
    b_sus_0 = _compute_blockiness_b(g_sus)
    blocks_re = embed_outguess02_simulated(blocks, payload_fraction=1.0, seed=seed)
    g_sus_1 = _idct_2d_blocks(blocks_re, qtable, h, w)
    b_sus_1 = _compute_blockiness_b(g_sus_1)
    s_slope = float(b_sus_1 - b_sus_0)

    small_warning = min(h, w) < 64
    if h < 24 or w < 24:
        return {
            "target": "OutGuess 0.2",
            "beta_hat": 0.0,
            "S": s_slope,
            "S_0": 0.0,
            "S_1": 0.0,
            "small_image_warning": True,
            "degenerate_calibration": True,
            "backend": dct["backend"],
        }

    # 4-pixel-crop self-calibration recompressed with exact original DQT
    g_crop = g_sus[4 : h - 4, 4 : w - 4]
    ch = (g_crop.shape[0] // 8) * 8
    cw = (g_crop.shape[1] // 8) * 8
    g_crop_trim = g_crop[:ch, :cw]
    cal_blocks = _fdct_2d_blocks(g_crop_trim, qtable)
    g_cal = _idct_2d_blocks(cal_blocks, qtable, ch, cw)

    b_cal_0 = _compute_blockiness_b(g_cal)
    cal_blocks_re1 = embed_outguess02_simulated(cal_blocks, payload_fraction=1.0, seed=seed + 1)
    g_cal_1 = _idct_2d_blocks(cal_blocks_re1, qtable, ch, cw)
    b_cal_1 = _compute_blockiness_b(g_cal_1)
    s0 = float(b_cal_1 - b_cal_0)

    # Full-stego reference slope S_1 starting from calibrated cover
    cal_stego_blocks = cal_blocks_re1
    b_stego_0 = b_cal_1
    cal_stego_re = embed_outguess02_simulated(cal_stego_blocks, payload_fraction=1.0, seed=seed + 2)
    b_stego_1 = _compute_blockiness_b(_idct_2d_blocks(cal_stego_re, qtable, ch, cw))
    s1 = float(b_stego_1 - b_stego_0)

    # Normalize blockiness slopes to calibrated spatial grid area if needed (4-px crop loses 1 boundary row/col)
    area_sus = max(1, (h // 8) * w + (w // 8) * h)
    area_cal = max(1, (ch // 8) * cw + (cw // 8) * ch)
    s_norm = s_slope * (area_cal / area_sus)

    denom = s0 - s1
    degenerate = abs(denom) < 1e-6
    beta_hat = ((s0 - s_norm) / denom) if not degenerate else 0.0

    return {
        "target": "OutGuess 0.2",
        "beta_hat": round(float(beta_hat), 4),
        "S": round(s_norm, 2),
        "S_0": round(s0, 2),
        "S_1": round(s1, 2),
        "B_s0": b_sus_0,
        "B_s1": b_sus_1,
        "B_cal0": b_cal_0,
        "B_cal1": b_cal_1,
        "dual_histogram_disparity": _dual_histogram_disparity(blocks, cal_blocks),
        "cooccurrence_disparity": _interblock_cooccurrence_disparity(blocks, cal_blocks),
        "small_image_warning": small_warning,
        "degenerate_calibration": degenerate,
        "backend": dct["backend"],
    }


def jpeg_pov_chi2_jsteg(
    filepath_or_dct: Union[str, Path, bytes, bytearray, Dict[str, Any]],
    prefer_native: bool = True,
) -> Dict[str, Any]:
    """
    Westfeld-Pfitzmann Pairs-of-Values (PoV) chi^2 test on non-zero JPEG AC DCT coefficients.
    Explicitly targets JSteg / OutGuess 0.1 (sequential/uncorrected LSB PoV equalization).
    """
    _require_numpy("jpeg_pov_chi2_jsteg")
    dct = (
        filepath_or_dct
        if isinstance(filepath_or_dct, dict) and "blocks" in filepath_or_dct
        else extract_jpeg_dct_coeffs(filepath_or_dct, prefer_native=prefer_native)
    )
    blocks = dct["blocks"]
    ac_flat = blocks.reshape(-1, 64)[:, 1:].ravel()
    nz = ac_flat[(ac_flat != 0) & (ac_flat != 1)]
    if nz.size < 40:
        return {
            "target": "JSteg / OutGuess 0.1",
            "chi2": 0.0,
            "df": 0,
            "p_value": 1.0,
            "pov_l1_disparity": 0.0,
            "n_coeffs": int(nz.size),
        }

    # Evaluate canonical non-zero value pairs (2k, 2k+1) with expected sum >= 5
    vals = nz[(nz >= -64) & (nz <= 63)]
    chi2 = 0.0
    df = 0
    l1 = 0.0
    for k in range(-32, 32):
        v0, v1 = 2 * k, 2 * k + 1
        if v0 in (0, 1) or v1 in (0, 1):
            continue
        c0 = int((vals == v0).sum())
        c1 = int((vals == v1).sum())
        tot = c0 + c1
        l1 += abs(c0 - c1)
        if tot >= 5:
            exp_v = 0.5 * tot
            chi2 += ((c0 - exp_v) ** 2 + (c1 - exp_v) ** 2) / exp_v
            df += 1

    df = max(1, df)
    p_val = _chi2_sf(chi2, df)
    return {
        "target": "JSteg / OutGuess 0.1",
        "chi2": round(float(chi2), 4),
        "df": df,
        "p_value": round(float(p_val), 8),
        "pov_l1_disparity": round(l1 / max(1, vals.size), 6),
        "n_coeffs": int(vals.size),
    }


def jpeg_f5_shrinkage_test(
    filepath_or_bytes: Union[str, Path, bytes, bytearray],
    prefer_native: bool = True,
) -> Dict[str, Any]:
    """
    F5 matrix-encoding shrinkage detector: measures excess AC=0 fraction relative
    to the 4-px-crop calibrated reference cover compressed with the same DQT.
    """
    _require_numpy("jpeg_f5_shrinkage_test")
    dct = extract_jpeg_dct_coeffs(filepath_or_bytes, prefer_native=prefer_native)
    blocks = dct["blocks"]
    qtable = dct["qtable"]
    h, w = dct["height"], dct["width"]

    ac_sus = blocks.reshape(-1, 64)[:, 1:].ravel()
    zero_frac_sus = float((ac_sus == 0).mean()) if ac_sus.size else 0.0

    if h < 24 or w < 24:
        return {
            "target": "F5 / Shrinkage",
            "zero_fraction_suspect": round(zero_frac_sus, 6),
            "zero_fraction_calibrated": round(zero_frac_sus, 6),
            "excess_zero_shrinkage": 0.0,
        }

    g_sus = _idct_2d_blocks(blocks, qtable, h, w)
    g_crop = g_sus[4 : h - 4, 4 : w - 4]
    ch = (g_crop.shape[0] // 8) * 8
    cw = (g_crop.shape[1] // 8) * 8
    cal_blocks = _fdct_2d_blocks(g_crop[:ch, :cw], qtable)
    ac_cal = cal_blocks.reshape(-1, 64)[:, 1:].ravel()
    zero_frac_cal = float((ac_cal == 0).mean()) if ac_cal.size else zero_frac_sus

    excess = zero_frac_sus - zero_frac_cal
    return {
        "target": "F5 / Shrinkage",
        "zero_fraction_suspect": round(zero_frac_sus, 6),
        "zero_fraction_calibrated": round(zero_frac_cal, 6),
        "excess_zero_shrinkage": round(excess, 6),
    }


def extract_text_stego_channels(text_bytes: Union[bytes, str]) -> Dict[str, Any]:
    """
    Extract hidden text steganography channels:
    - Trailing line-end space (' ', bit 0) / tab ('\\t', bit 1) bitstreams
    - Unicode zero-width sequences (U+200B, U+200C, U+200D, U+200E, U+200F, U+2060, U+FEFF)
    - Mixed CRLF ('\\r\\n') / LF ('\\n') line-ending patterns.
    """
    raw = text_bytes.encode("utf-8") if isinstance(text_bytes, str) else bytes(text_bytes)
    text = raw.decode("utf-8", errors="replace")

    # Line ending pattern analysis
    crlf_count = raw.count(b"\r\n")
    lf_only_count = raw.count(b"\n") - crlf_count
    line_ending_bits: List[int] = []
    pos = 0
    while True:
        idx = raw.find(b"\n", pos)
        if idx == -1:
            break
        line_ending_bits.append(1 if (idx > 0 and raw[idx - 1 : idx] == b"\r") else 0)
        pos = idx + 1

    # Trailing whitespace extraction per line (snow-style space/tab encoding)
    trailing_ws_bits: List[int] = []
    trailing_lines = 0
    for line in text.splitlines():
        i = len(line) - 1
        ws_chars: List[str] = []
        while i >= 0 and line[i] in (" ", "\t"):
            ws_chars.append(line[i])
            i -= 1
        if ws_chars:
            trailing_lines += 1
            for ch in reversed(ws_chars):
                trailing_ws_bits.append(1 if ch == "\t" else 0)

    # Unicode zero-width extraction
    zw_chars = {
        "\u200b": 0,
        "\u200c": 1,
        "\u200d": 2,
        "\u200e": 3,
        "\u200f": 4,
        "\u2060": 5,
        "\ufeff": 6,
    }
    zw_found = [ch for ch in text if ch in zw_chars]

    def _bits_to_bytes(bits: Sequence[int]) -> bytes:
        n_full = (len(bits) // 8) * 8
        out_b = bytearray()
        for b_start in range(0, n_full, 8):
            val = 0
            for offset in range(8):
                val = (val << 1) | bits[b_start + offset]
            out_b.append(val)
        return bytes(out_b)

    ws_bytes = _bits_to_bytes(trailing_ws_bits)
    eol_bytes = _bits_to_bytes(line_ending_bits)

    return {
        "trailing_ws_bit_count": len(trailing_ws_bits),
        "trailing_ws_lines": trailing_lines,
        "trailing_ws_bytes_hex": ws_bytes.hex(),
        "trailing_ws_ascii": ws_bytes.decode("latin-1", errors="replace") if ws_bytes else "",
        "zero_width_count": len(zw_found),
        "zero_width_symbols": [ord(c) for c in zw_found],
        "crlf_count": crlf_count,
        "lf_only_count": lf_only_count,
        "mixed_line_endings": crlf_count > 0 and lf_only_count > 0,
        "eol_bit_count": len(line_ending_bits),
        "eol_bytes_hex": eol_bytes.hex(),
        "byte_entropy": round(shannon_entropy_bytes(raw), 4),
    }


__all__ = [
    "UnsupportedJpegModeError",
    "encode_minimal_baseline_jpeg",
    "extract_jpeg_dct_coeffs_pure_python",
    "extract_jpeg_dct_coeffs",
    "embed_outguess02_simulated",
    "fridrich_outguess02_blockiness",
    "jpeg_pov_chi2_jsteg",
    "jpeg_f5_shrinkage_test",
    "extract_text_stego_channels",
    "detect_incompatible_jpeg_blocks",
]


def _rank1_dct_update(
    dct: np.ndarray,
    i: int,
    j: int,
    delta: float,
    c_mat: np.ndarray,
) -> np.ndarray:
    """O(64) rank-1 outer-product update to 8x8 DCT matrix when spatial pixel (i, j) changes by delta."""
    return dct + delta * np.outer(c_mat[:, i], c_mat[:, j])


def _solve_block_antecedent(
    c_quant: np.ndarray,
    qtable_f: np.ndarray,
    c_mat: np.ndarray,
    max_iters: int = 512,
) -> Tuple[bool, int]:
    """
    Rank-1 gradient-guided A* antecedent search (Levecque-Butora-Bas 2402.13660v2).
    Returns (solved, iters_used).
    """
    import heapq

    deq = c_quant.astype(np.float64) * qtable_f
    x0_float = c_mat.T @ deq @ c_mat + 128.0
    x0 = np.clip(np.rint(x0_float), 0, 255).astype(np.uint8)
    dct0 = c_mat @ (x0.astype(np.float64) - 128.0) @ c_mat.T
    g0 = float(np.max(np.abs(c_quant.astype(np.float64) - dct0 / qtable_f)))
    if g0 < 0.5:
        return True, 0

    visited = {x0.tobytes()}
    heap: List[Tuple[float, int, bytes, np.ndarray]] = [(g0, 0, x0.tobytes(), dct0)]
    counter = 1
    iters = 0

    while heap and iters < max_iters:
        g_cur, _, state_bytes, dct_cur = heapq.heappop(heap)
        if g_cur < 0.5:
            return True, iters
        iters += 1

        x_cur = np.frombuffer(state_bytes, dtype=np.uint8).reshape(8, 8)
        dx = c_mat.T @ (deq - dct_cur) @ c_mat
        flat_idx = np.argsort(np.abs(dx).ravel())[::-1][:8]

        for idx in flat_idx:
            r, col = divmod(int(idx), 8)
            step = int(np.sign(dx[r, col]))
            if step == 0:
                continue
            new_val = int(x_cur[r, col]) + step
            if new_val < 0 or new_val > 255:
                continue
            x_new = x_cur.copy()
            x_new[r, col] = new_val
            b_new = x_new.tobytes()
            if b_new in visited:
                continue
            visited.add(b_new)
            dct_new = _rank1_dct_update(dct_cur, r, col, float(step), c_mat)
            g_new = float(np.max(np.abs(c_quant.astype(np.float64) - dct_new / qtable_f)))
            if g_new < 0.5:
                return True, iters
            heapq.heappush(heap, (g_new, counter, b_new, dct_new))
            counter += 1

    return False, iters


def detect_incompatible_jpeg_blocks(
    filepath_or_bytes: Union[str, Path, bytes, bytearray],
    max_blocks: int = 128,
    max_iters: int = 512,
    p0_null: float = 1e-3,
    prefer_native: bool = True,
) -> Dict[str, Any]:
    """
    Levecque-Butora-Bas (2402.13660v2) QF100 Incompatible JPEG Block Steganalysis.
    """
    _require_numpy("detect_incompatible_jpeg_blocks")
    import math

    info = extract_jpeg_dct_coeffs(filepath_or_bytes, prefer_native=prefer_native)
    qtable = np.asarray(info["qtable"], dtype=np.int64)
    qmax = int(qtable.max())
    if qmax > 2:
        return {
            "applicable": False,
            "reason": "Incompatible-block non-surjectivity vanishes below QF99",
            "qtable_max": qmax,
            "unsolved_ratio": 0.0,
            "llr_score": 0.0,
        }

    blocks = np.asarray(info["blocks"], dtype=np.int64)
    nb_h, nb_w = blocks.shape[0], blocks.shape[1]
    flat_blocks = blocks.reshape(-1, 8, 8)
    c_mat = _dct_basis_1d()
    qtable_f = qtable.astype(np.float64)

    # Rank blocks descending by spatial rounding-error variance Var(dx)
    variances: List[Tuple[float, int]] = []
    for idx in range(flat_blocks.shape[0]):
        c_q = flat_blocks[idx]
        deq = c_q.astype(np.float64) * qtable_f
        x0 = np.clip(np.rint(c_mat.T @ deq @ c_mat + 128.0), 0, 255).astype(np.float64) - 128.0
        dct0 = c_mat @ x0 @ c_mat.T
        dx = c_mat.T @ (deq - dct0) @ c_mat
        variances.append((float(np.var(dx)), idx))

    variances.sort(key=lambda item: item[0], reverse=True)
    selected = [idx for _, idx in variances[:max_blocks]]

    unsolved = 0
    for idx in selected:
        solved, _ = _solve_block_antecedent(flat_blocks[idx], qtable_f, c_mat, max_iters=max_iters)
        if not solved:
            unsolved += 1

    b_total = len(selected)
    p_hat = unsolved / b_total if b_total > 0 else 0.0
    if b_total > 0 and p_hat > p0_null:
        p_hat_clamped = min(p_hat, 1.0 - 1e-12)
        llr = 2.0 * (
            unsolved * math.log(p_hat_clamped / p0_null)
            + (b_total - unsolved) * math.log((1.0 - p_hat_clamped) / (1.0 - p0_null))
        )
    else:
        llr = 0.0

    return {
        "applicable": True,
        "qtable_max": qmax,
        "blocks_total": int(nb_h * nb_w),
        "blocks_tested": b_total,
        "unsolved_blocks": unsolved,
        "unsolved_ratio": p_hat,
        "llr_score": float(llr),
    }
