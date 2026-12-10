"""Unit tests for Wave 2 stego_dct (zero-Pillow JPEG codec, DRI/RSTm, SOF2 routing, Fridrich OutGuess 0.2, PoV, F5, text stego)."""

from __future__ import annotations

import os
import unittest

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]

from ciphers.stego_dct import (
    UnsupportedJpegModeError,
    embed_outguess02_simulated,
    encode_minimal_baseline_jpeg,
    extract_jpeg_dct_coeffs,
    extract_jpeg_dct_coeffs_pure_python,
    extract_text_stego_channels,
    fridrich_outguess02_blockiness,
    jpeg_f5_shrinkage_test,
    jpeg_pov_chi2_jsteg,
)


def _make_natural_luma(h: int = 256, w: int = 256) -> np.ndarray:
    """Photographic-like textured synthetic image (seeded local PRNG, zero external dependencies)."""
    rng = np.random.default_rng(7)
    y = np.arange(h, dtype=np.float64)[:, None]
    x = np.arange(w, dtype=np.float64)[None, :]
    img = (
        128.0
        + 38.0 * np.sin(x * 0.13 + y * 0.09)
        + 25.0 * np.cos(x * 0.37 - y * 0.29)
        + 18.0 * np.sin(x * 0.71 + y * 0.63)
        + rng.normal(0.0, 14.0, size=(h, w))
    )
    return np.clip(np.rint(img), 0, 255).astype(np.uint8)


@unittest.skipIf(np is None, "requires numpy")
class TestStegoDct(unittest.TestCase):
    def test_pure_python_encoder_decoder_and_dri_rstm_and_no_native_fallback(self) -> None:
        img = _make_natural_luma(96, 96)
        jpg_plain = encode_minimal_baseline_jpeg(img, quality=80, restart_interval=0)
        jpg_dri = encode_minimal_baseline_jpeg(img, quality=80, restart_interval=7)

        res_py = extract_jpeg_dct_coeffs_pure_python(jpg_plain)
        res_dri = extract_jpeg_dct_coeffs_pure_python(jpg_dri)
        self.assertEqual(res_py["blocks"].shape, (12, 12, 8, 8))
        self.assertTrue(np.array_equal(res_py["blocks"], res_dri["blocks"]))
        self.assertTrue(np.array_equal(res_py["qtable"], res_dri["qtable"]))

        # Verify native C parity when available
        res_c = extract_jpeg_dct_coeffs(jpg_dri, prefer_native=True)
        self.assertTrue(np.array_equal(res_c["blocks"], res_py["blocks"]))
        self.assertTrue(np.array_equal(res_c["qtable"], res_py["qtable"]))

        # Verify TRITHEMIUS_NO_NATIVE=1 pure-Python fallback produces identical blocks + raises UnsupportedJpegModeError on SOF2
        old_env = os.environ.get("TRITHEMIUS_NO_NATIVE")
        try:
            os.environ["TRITHEMIUS_NO_NATIVE"] = "1"
            res_no_c = extract_jpeg_dct_coeffs(jpg_dri, prefer_native=True)
            self.assertEqual(res_no_c["backend"], "pure_python_sof0")
            self.assertTrue(np.array_equal(res_no_c["blocks"], res_py["blocks"]))

            # Synthetic SOF2 marker inside JPEG bytes must fail explicitly without silent corruption
            fake_sof2 = jpg_plain.replace(b"\xFF\xC0", b"\xFF\xC2", 1)
            with self.assertRaises(UnsupportedJpegModeError):
                extract_jpeg_dct_coeffs(fake_sof2, prefer_native=True)
        finally:
            if old_env is None:
                os.environ.pop("TRITHEMIUS_NO_NATIVE", None)
            else:
                os.environ["TRITHEMIUS_NO_NATIVE"] = old_env

    def test_fridrich_outguess02_clean_vs_50pct_vs_100pct_and_pov_jsteg(self) -> None:
        img = _make_natural_luma(256, 256)
        jpg_clean = encode_minimal_baseline_jpeg(img, quality=75)
        parsed_clean = extract_jpeg_dct_coeffs_pure_python(jpg_clean)
        blocks_clean = parsed_clean["blocks"]
        qt = parsed_clean["qtable"]

        # Embed 50% and 100% 2-pass OutGuess 0.2
        blocks_50 = embed_outguess02_simulated(blocks_clean, payload_fraction=0.50, seed=42)
        blocks_100 = embed_outguess02_simulated(blocks_clean, payload_fraction=1.00, seed=43)
        jpg_50 = encode_minimal_baseline_jpeg(quantized_blocks=blocks_50, qtable=qt, height=256, width=256)
        jpg_100 = encode_minimal_baseline_jpeg(quantized_blocks=blocks_100, qtable=qt, height=256, width=256)

        # OutGuess 0.2 resists naive PoV chi^2, whereas sequential JSteg triggers strongly!
        pov_og = jpeg_pov_chi2_jsteg(jpg_100)
        self.assertEqual(pov_og["target"], "JSteg / OutGuess 0.1")

        rng = np.random.default_rng(99)
        blocks_jsteg = blocks_clean.copy()
        flat_j = blocks_jsteg.reshape(-1, 64)
        for bi in range(len(flat_j)):
            for ci in range(1, 64):
                v = int(flat_j[bi, ci])
                if v not in (0, 1):
                    flat_j[bi, ci] = (v & ~1) | int(rng.integers(0, 2))
        jpg_jsteg = encode_minimal_baseline_jpeg(quantized_blocks=blocks_jsteg, qtable=qt, height=256, width=256)
        pov_js = jpeg_pov_chi2_jsteg(jpg_jsteg)
        self.assertGreater(pov_js["p_value"], 0.15)  # equalized pairs => high p_value / low chi2 in PoV!
        self.assertLess(pov_js["pov_l1_disparity"], pov_og["pov_l1_disparity"] + 0.05)

        # Fridrich OutGuess 0.2 beta_hat discriminates clean << 50% < 100%
        fg_clean = fridrich_outguess02_blockiness(jpg_clean)
        fg_50 = fridrich_outguess02_blockiness(jpg_50)
        fg_100 = fridrich_outguess02_blockiness(jpg_100)
        self.assertLess(abs(fg_clean["beta_hat"]), 0.15)
        self.assertGreater(fg_50["beta_hat"], fg_clean["beta_hat"] + 0.30)
        self.assertGreater(fg_100["beta_hat"], fg_50["beta_hat"] + 0.25)

        # Small image guard (< 64px) triggers warning cleanly
        small_jpg = encode_minimal_baseline_jpeg(_make_natural_luma(40, 40), quality=75)
        fg_small = fridrich_outguess02_blockiness(small_jpg)
        self.assertTrue(fg_small["small_image_warning"])

    def test_f5_shrinkage_and_text_stego_channels(self) -> None:
        img = _make_natural_luma(256, 256)
        jpg_clean = encode_minimal_baseline_jpeg(img, quality=75)
        parsed = extract_jpeg_dct_coeffs_pure_python(jpg_clean)
        blocks = parsed["blocks"].copy()
        flat = blocks.reshape(-1, 64)
        # Simulate F5 shrinkage: shrink half of |c| == 1 AC coeffs to 0
        for bi in range(len(flat)):
            for ci in range(1, 64):
                if abs(int(flat[bi, ci])) == 1 and (bi + ci) % 2 == 0:
                    flat[bi, ci] = 0
        jpg_f5 = encode_minimal_baseline_jpeg(
            quantized_blocks=blocks, qtable=parsed["qtable"], height=256, width=256
        )
        f5_clean = jpeg_f5_shrinkage_test(jpg_clean)
        f5_stego = jpeg_f5_shrinkage_test(jpg_f5)
        self.assertGreater(f5_stego["excess_zero_shrinkage"], f5_clean["excess_zero_shrinkage"] + 0.03)

        # Text stego extraction: hide byte 'A' (0x41 = 01000001) across 8 lines of space/tab
        bits = [0, 1, 0, 0, 0, 0, 0, 1]
        lines = [f"line{i}" + ("\t" if b else " ") for i, b in enumerate(bits)]
        sample = ("line_pre\u200b\u200c\r\n" + "\n".join(lines) + "\n").encode("utf-8")
        txt_res = extract_text_stego_channels(sample)
        self.assertEqual(txt_res["trailing_ws_bit_count"], 8)
        self.assertEqual(txt_res["trailing_ws_ascii"], "A")
        self.assertEqual(txt_res["zero_width_count"], 2)
        self.assertTrue(txt_res["mixed_line_endings"])

    def test_baseline_jpeg_with_ffc2_in_com_marker_succeeds_without_native(self) -> None:
        img = _make_natural_luma(64, 64)
        jpg = encode_minimal_baseline_jpeg(img, quality=75)
        com_seg = b"\xFF\xFE\x00\x06\xFF\xC2\x00\x00"
        with_com = jpg[:2] + com_seg + jpg[2:]
        res = extract_jpeg_dct_coeffs(with_com, prefer_native=False)
        self.assertEqual(res["backend"], "pure_python_sof0")
        self.assertEqual(res["blocks"].shape, (8, 8, 8, 8))

    def test_malformed_jpeg_segments_raise_value_error(self) -> None:
        # Truncated DQT
        with self.assertRaises(ValueError):
            extract_jpeg_dct_coeffs_pure_python(b"\xFF\xD8\xFF\xDB\x00\x05\x00\x01\x02")
        # Truncated DHT
        with self.assertRaises(ValueError):
            extract_jpeg_dct_coeffs_pure_python(b"\xFF\xD8\xFF\xC4\x00\x04\x00\x01")
        # Invalid zero length segment (< 2)
        with self.assertRaises(ValueError):
            extract_jpeg_dct_coeffs_pure_python(b"\xFF\xD8\xFF\xE0\x00\x01\x00")
        # SOF0 with h_samp = 0
        sof0_zero_h = b"\xFF\xD8\xFF\xC0\x00\x0B\x08\x00\x08\x00\x08\x01\x01\x01\x00\xFF\xDA\x00\x06\x01\x01\x00"
        with self.assertRaises(ValueError):
            extract_jpeg_dct_coeffs_pure_python(sof0_zero_h)
        # Missing Huffman table in SOS
        img = _make_natural_luma(16, 16)
        jpg = encode_minimal_baseline_jpeg(img, quality=75)
        no_dht = jpg[:2] + b"\xFF\xC0\x00\x0B\x08\x00\x10\x00\x10\x01\x01\x11\x00\xFF\xDA\x00\x08\x01\x01\x00\x00\x3F\x00\x00\xFF\xD9"
        with self.assertRaises(ValueError):
            extract_jpeg_dct_coeffs_pure_python(no_dht)


if __name__ == "__main__":
    unittest.main()
