import unittest
try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]


@unittest.skipIf(np is None, "requires numpy")
class TestAnchorWordLattice(unittest.TestCase):
    def test_beta_bin_probabilities_no_singularities(self) -> None:
        from ciphers.book_xor import AnchorWordLattice

        vocab = [f"w{i}" for i in range(10)]
        anchors = {100: "w0", 200: "w9"}
        lattice = AnchorWordLattice(vocab=vocab, anchors=anchors)

        for code, expected_peak_idx in [(100, 0), (150, 4), (200, 9)]:
            probs = lattice.code_word_probabilities(code)
            self.assertEqual(len(probs), len(vocab))
            self.assertAlmostEqual(sum(probs), 1.0, places=6)
            self.assertTrue(all(p > 0.0 for p in probs))
            if code == 100:
                self.assertEqual(int(np.argmax(probs)), expected_peak_idx)
            elif code == 200:
                self.assertEqual(int(np.argmax(probs)), expected_peak_idx)
            else:
                # m=0.5 should peak in the middle (index 4 or 5)
                self.assertIn(int(np.argmax(probs)), (4, 5))

    def test_decode_lattice_beam_with_anchors_and_lm(self) -> None:
        from ciphers.book_xor import AnchorWordLattice

        vocab = ["alpha", "bravo", "charlie", "delta", "echo"]
        anchors = {10: "alpha", 50: "echo"}
        lattice = AnchorWordLattice(vocab=vocab, anchors=anchors)

        # Without LM, code 10 -> alpha, code 50 -> echo
        paths = lattice.decode_lattice_beam([10, 30, 50], beam_width=8, lambda_lm=0.0)
        self.assertTrue(len(paths) > 0)
        best_words, best_score = paths[0]
        self.assertEqual(best_words[0], "alpha")
        self.assertEqual(best_words[-1], "echo")
        self.assertTrue(np.isfinite(best_score))

        # With strong LM favoring ("alpha", "delta", "echo")
        def lm_fn(prev_w: str, curr_w: str) -> float:
            if (prev_w, curr_w) in (("alpha", "delta"), ("delta", "echo")):
                return 5.0
            return -5.0

        paths_lm = lattice.decode_lattice_beam([10, 30, 50], beam_width=16, lambda_lm=1.0, lm_bigram_fn=lm_fn)
        self.assertEqual(paths_lm[0][0], ["alpha", "delta", "echo"])


class TestAliceOnnxHook(unittest.TestCase):
    def test_absent_alice_z29_onnx_returns_none(self) -> None:
        from ciphers.ane_engine import load_alice_bijective_model, predict_alice_affinity

        # Unless user actually placed alice_z29.onnx in ~/.cache/trithemius/onnx_models/,
        # this must cleanly return None without raising.
        sess = load_alice_bijective_model(model_path="/nonexistent/path/alice_z29.onnx")
        self.assertIsNone(sess)
        pred = predict_alice_affinity([0, 1, 2, 3], model_path="/nonexistent/path/alice_z29.onnx")
        self.assertIsNone(pred)


@unittest.skipIf(np is None, "requires numpy")
class TestIncompatibleJpegBlocks(unittest.TestCase):
    def test_rank1_dct_parity_exact(self) -> None:
        from ciphers.stego_dct import _dct_basis_1d, _fdct_2d_blocks, _rank1_dct_update

        rng = np.random.default_rng(42)
        block = rng.integers(10, 245, size=(8, 8), dtype=np.int64)
        qtable = np.ones((8, 8), dtype=np.int64)

        c = _dct_basis_1d()
        x_centered = block.astype(np.float64) - 128.0
        dct = c @ x_centered @ c.T

        # Perturb pixel (3, 5) by +1
        i, j, delta = 3, 5, 1.0
        dct_rank1 = _rank1_dct_update(dct, i, j, delta, c)

        block_pert = block.copy()
        block_pert[i, j] += 1
        dct_full = c @ (block_pert.astype(np.float64) - 128.0) @ c.T

        max_err = float(np.max(np.abs(dct_rank1 - dct_full)))
        self.assertLess(max_err, 1e-10)

        # Also check against _fdct_2d_blocks quantization
        q_full = _fdct_2d_blocks(block_pert.astype(np.uint8), qtable)[0, 0]
        q_rank1 = np.rint(dct_rank1 / qtable.astype(np.float64)).astype(np.int64)
        np.testing.assert_array_equal(q_rank1, q_full)

    def test_qf90_returns_not_applicable(self) -> None:
        from ciphers.stego_dct import encode_minimal_baseline_jpeg, detect_incompatible_jpeg_blocks

        rng = np.random.default_rng(123)
        img = rng.integers(0, 256, size=(16, 16), dtype=np.uint8)
        jpg = encode_minimal_baseline_jpeg(img, quality=90)
        res = detect_incompatible_jpeg_blocks(jpg, prefer_native=False)
        self.assertFalse(res["applicable"])
        self.assertGreater(res["qtable_max"], 2)
        self.assertEqual(res["unsolved_ratio"], 0.0)
        self.assertEqual(res["llr_score"], 0.0)

    def test_clean_qf100_has_zero_unsolved_blocks(self) -> None:
        from ciphers.stego_dct import encode_minimal_baseline_jpeg, detect_incompatible_jpeg_blocks

        y = np.linspace(40, 200, 16, dtype=np.float64)
        x = np.linspace(30, 210, 16, dtype=np.float64)
        img = np.rint(0.5 * (y[:, None] + x[None, :])).astype(np.uint8)
        jpg = encode_minimal_baseline_jpeg(img, quality=100)
        res = detect_incompatible_jpeg_blocks(jpg, max_blocks=16, max_iters=512, prefer_native=False)
        self.assertTrue(res["applicable"])
        self.assertEqual(res["unsolved_blocks"], 0)
        self.assertEqual(res["unsolved_ratio"], 0.0)
        self.assertEqual(res["llr_score"], 0.0)

    def test_tampered_qf100_detects_incompatible_blocks(self) -> None:
        from ciphers.stego_dct import (
            _dct_basis_1d,
            detect_incompatible_jpeg_blocks,
        )

        # Construct a 1x1 block (8x8) QF100 JPEG where coefficients are impossible for any uint8 block
        # e.g., DC = 2000 (which corresponds to spatial mean ~ 2000/8 + 128 = 378 > 255!)
        # Actually let's test the block solver directly or encode a tampered block via _encode_blocks_qf100
        # Wait: encode_minimal_baseline_jpeg takes spatial uint8; we can test _solve_block_antecedent
        # or craft a QF100 JPEG with out-of-range DC/AC.
        from ciphers.stego_dct import _solve_block_antecedent

        c = _dct_basis_1d()
        qtable = np.ones((8, 8), dtype=np.float64)
        # Impossible block: DC=1500 -> spatial mean 1500/8 + 128 = 315.5 > 255
        c_impossible = np.zeros((8, 8), dtype=np.int64)
        c_impossible[0, 0] = 1500
        solved, iters = _solve_block_antecedent(c_impossible, qtable, c, max_iters=128)
        self.assertFalse(solved)
        self.assertGreater(iters, 0)


if __name__ == "__main__":
    unittest.main()
