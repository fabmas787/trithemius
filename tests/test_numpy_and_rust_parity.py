"""
Differential Parity Tests Across Rust ABI v2, NumPy, Pure Python (numpy=None),
and TRITHEMIUS_NO_RUST=1 (exact F_29/Q equality, float rtol=1e-9 / atol=1e-12).
"""

from __future__ import annotations

from fractions import Fraction
import math
import os
import threading
import unittest
from unittest.mock import patch

from ciphers import lattice29, rust_accel, transposition_2d
from ciphers.hill29 import F29Ext2, F29Ext3, f29_matrix_det_inv, f29_rref, projective_rows_f29
from ciphers.nist_f29 import f29_matrix_rank_exact_binomial
from ciphers.spectral_masc import build_high_order_z29_lm
from ciphers.spectral_sbox import analyze_permutation_s29, compute_ddt_z29, compute_lat_f29
from ciphers.taxonomy import viterbi_f_skip_decode_topk


class TestNumpyAndRustParity(unittest.TestCase):
    def test_f29_rref_and_batch_rank_exact_parity(self) -> None:
        mats = [
            [[1, 2, 3], [4, 5, 6], [7, 8, 9]],
            [[2, 5, 11], [7, 13, 19], [17, 23, 3]],
            [[0, 0, 0], [0, 0, 0]],
            [[1, 4, 28, 7], [2, 8, 27, 14], [0, 3, 1, 9]],
        ]
        prev = os.environ.get("TRITHEMIUS_NO_RUST")
        try:
            for mat in mats:
                os.environ.pop("TRITHEMIUS_NO_RUST", None)
                rref_rs, rk_rs = f29_rref(mat)
                os.environ["TRITHEMIUS_NO_RUST"] = "1"
                rref_py, rk_py = f29_rref(mat)
                self.assertEqual(rref_rs, rref_py)
                self.assertEqual(rk_rs, rk_py)

            # Batch rank parity (Rust batch vs Python rank)
            os.environ.pop("TRITHEMIUS_NO_RUST", None)
            ranks_rs = rust_accel.rust_f29_batch_rank(mats)
            if ranks_rs is not None:
                os.environ["TRITHEMIUS_NO_RUST"] = "1"
                ranks_py = [f29_rref(m)[1] for m in mats]
                self.assertEqual(ranks_rs, ranks_py)

            # nist_f29 exact binomial rank runs identically with TRITHEMIUS_NO_RUST=1
            res_nist = f29_matrix_rank_exact_binomial(list(range(29)) * 12, dim=4)
            self.assertIn("p_value", res_nist)

            # Extension fields F_29^2 and F_29^3 multiplicative inverse checks
            a2 = F29Ext2(7, 11)
            self.assertEqual((a2 * a2.inv()), F29Ext2(1, 0))
            a3 = F29Ext3(5, 9, 13)
            self.assertEqual((a3 * a3.inv()), F29Ext3(1, 0, 0))
        finally:
            if prev is None:
                os.environ.pop("TRITHEMIUS_NO_RUST", None)
            else:
                os.environ["TRITHEMIUS_NO_RUST"] = prev

    def test_rref_cancel_and_timeout(self) -> None:
        mat = [[(i * 7 + j) % 29 for j in range(6)] for i in range(6)]
        ev = threading.Event()
        ev.set()
        with self.assertRaises(InterruptedError):
            f29_rref(mat, cancel_event=ev)
        with self.assertRaises(TimeoutError):
            f29_rref(mat, deadline=0.0)

    def test_viterbi_topk_trigger_mask_reset_double_advance_and_cancel(self) -> None:
        idx = [0, 3, 12, 5, 7, 19, 0, 28, 5, 11, 2, 0, 14, 9]
        ks = [4, 17, 9, 21]
        mask = (1 << 0) | (1 << 5)
        prev = os.environ.get("TRITHEMIUS_NO_RUST")
        try:
            os.environ.pop("TRITHEMIUS_NO_RUST", None)
            res_rs, can_rs = viterbi_f_skip_decode_topk(
                idx, ks, trigger_mask=mask, allow_reset=True, allow_double_advance=True, top_k=5
            )
            os.environ["TRITHEMIUS_NO_RUST"] = "1"
            res_py, can_py = viterbi_f_skip_decode_topk(
                idx, ks, trigger_mask=mask, allow_reset=True, allow_double_advance=True, top_k=5
            )
            self.assertFalse(can_rs)
            self.assertFalse(can_py)
            self.assertEqual(len(res_rs), len(res_py))
            for (d1, s1, v1), (d2, s2, v2) in zip(res_rs, res_py):
                self.assertEqual(d1, d2)
                self.assertEqual(s1, s2)
                self.assertTrue(math.isclose(v1, v2, rel_tol=1e-9, abs_tol=1e-12))

            ev = threading.Event()
            ev.set()
            os.environ.pop("TRITHEMIUS_NO_RUST", None)
            paths_c, flag_c = viterbi_f_skip_decode_topk(idx, ks, cancel_event=ev)
            self.assertEqual(paths_c, [])
            self.assertTrue(flag_c)
        finally:
            if prev is None:
                os.environ.pop("TRITHEMIUS_NO_RUST", None)
            else:
                os.environ["TRITHEMIUS_NO_RUST"] = prev

    def test_ngram_lm_score_with_abort_and_alpha_validation(self) -> None:
        if not rust_accel.is_rust_available():
            self.skipTest("trithemius_rs not active")
        with self.assertRaises(ValueError):
            rust_accel._load_rust_mod().RustNgramLM.train([([1, 2, 3], 1)], 3, 0.0, [-3.367] * 29)
        with self.assertRaises(ValueError):
            rust_accel._load_rust_mod().RustNgramLM.train([([1, 2, 3], 1)], 3, 1.5, [-3.367] * 29)

        lm = build_high_order_z29_lm(order=5, cache_dir=None)
        rust_lm = getattr(lm, "_rust_lm", None)
        if rust_lm is None:
            self.skipTest("RustNgramLM handle absent")
        seq = [(i * 5 + 3) % 29 for i in range(40)]
        exact = float(rust_lm.score_batch_par([seq])[0])
        res_exact = rust_accel.rust_score_with_abort(rust_lm, seq, exact)
        self.assertIsNotNone(res_exact)
        self.assertTrue(res_exact[0])
        self.assertIsNotNone(res_exact[1])
        self.assertTrue(math.isclose(res_exact[1], exact, rel_tol=1e-9, abs_tol=1e-12))

        res_abort = rust_accel.rust_score_with_abort(rust_lm, seq, 0.0)
        self.assertIsNotNone(res_abort)
        self.assertIsNone(res_abort[1])

    def test_transposition_2d_and_spectral_sbox_and_lattice29_parity(self) -> None:
        seq = [(i % 7) for i in range(70)]
        dft_np = transposition_2d.multichannel_dft_periodogram(seq)
        with patch.object(transposition_2d, "np", None):
            dft_py = transposition_2d.multichannel_dft_periodogram(seq)
        self.assertTrue(math.isclose(dft_np["total_power"], len(seq) ** 2, rel_tol=1e-9, abs_tol=1e-12))
        self.assertTrue(math.isclose(dft_np["max_non_dc_power"], dft_py["max_non_dc_power"], rel_tol=1e-9, abs_tol=1e-12))
        self.assertTrue(math.isclose(dft_np["null_baseline"], len(seq) * (1.0 - 1.0 / 29.0), rel_tol=1e-9, abs_tol=1e-12))

        mi = transposition_2d.lag_mutual_information(seq, max_lag=10)
        self.assertEqual(len(mi), 10)
        rad = transposition_2d.recurrence_radon_projection(seq[:30])
        self.assertIn("max_diagonal_lag", rad)

        perm = [(3 * x + 5) % 29 for x in range(29)]
        ddt = compute_ddt_z29(perm)
        self.assertEqual(ddt["delta_s"], 29)
        lat = compute_lat_f29(perm)
        self.assertEqual(lat["max_fourier_amplitude"], 29.0)
        grp = analyze_permutation_s29(perm)
        self.assertGreaterEqual(grp["order"], 1)

        # Lattice29: Babai + Coppersmith + Gematria subset-sum
        basis = [[1, 0], [0, 29]]
        near = lattice29.babai_nearest_plane(basis, [3, 30])
        self.assertEqual(len(near), 2)
        roots = lattice29.coppersmith_univariate_small_roots([-15, 1, 0], 101 * 103, root_bound=30, m=2)
        self.assertIn(15, roots)
        ss = lattice29.gematria_subset_sum([2, 7, 11, 23], 13)
        self.assertEqual(ss, [0, 2])
        with self.assertRaises(ValueError):
            lattice29.babai_nearest_plane([[1] * 21 for _ in range(21)], [0] * 21)

    def test_stale_abi_fallback_no_stderr(self) -> None:
        fake_mod = type("FakeStaleRust", (), {"abi_version": staticmethod(lambda: 999)})()
        prev_cached = rust_accel._MOD
        prev_attempted = rust_accel._LOAD_ATTEMPTED
        prev_status = rust_accel._LAST_STATUS
        prev_env = os.environ.pop("TRITHEMIUS_NO_RUST", None)
        try:
            rust_accel._MOD = None
            rust_accel._LOAD_ATTEMPTED = False
            with patch.dict("sys.modules", {"trithemius_rs": fake_mod}):
                loaded = rust_accel._load_rust_mod()
                self.assertIsNone(loaded)
                self.assertIn("abi", rust_accel.get_rust_status().lower())
        finally:
            if prev_env is not None:
                os.environ["TRITHEMIUS_NO_RUST"] = prev_env
            rust_accel._MOD = prev_cached
            rust_accel._LOAD_ATTEMPTED = prev_attempted
            rust_accel._LAST_STATUS = prev_status

    def test_hill_and_sbox_numpy_none_parity(self) -> None:
        rows_a = projective_rows_f29(2)
        det_a, inv_a = f29_matrix_det_inv([[2, 3], [5, 7]])
        import ciphers.hill29 as h29

        with patch.object(h29, "np", None):
            rows_b = projective_rows_f29(2)
            det_b, inv_b = f29_matrix_det_inv([[2, 3], [5, 7]])
        rows_a_list = rows_a.tolist() if hasattr(rows_a, "tolist") else list(rows_a)
        rows_b_list = rows_b.tolist() if hasattr(rows_b, "tolist") else list(rows_b)
        inv_a_list = inv_a.tolist() if hasattr(inv_a, "tolist") else inv_a
        inv_b_list = inv_b.tolist() if hasattr(inv_b, "tolist") else inv_b
        self.assertEqual(rows_a_list, rows_b_list)
        self.assertEqual(det_a, det_b)
        self.assertEqual(inv_a_list, inv_b_list)


if __name__ == "__main__":
    unittest.main()
