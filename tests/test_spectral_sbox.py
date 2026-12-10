"""Unit tests for Wave 2 spectral_sbox (disjoint S-Box families, DDT/DFT/DLCT/MS, sweep)."""

from __future__ import annotations

import threading
import unittest

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]

from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.spectral_sbox import (
    generate_affine_inverse_maps,
    generate_mobius_bijections,
    generate_power_affine_maps,
    mattson_solomon_f29,
    profile_z29_bijection,
    sweep_nonlinear_z29,
)


def _to_indices(text: str) -> list[int]:
    return [INDEX_BY_RUNE[c] for c in latin_to_rune(text) if c in INDEX_BY_RUNE]


class TestSpectralSbox(unittest.TestCase):
    def test_disjoint_family_counts_and_bijectivity(self) -> None:
        aff_inv, _ = generate_affine_inverse_maps()
        pwr, _ = generate_power_affine_maps(include_trivial=False)
        mob, _ = generate_mobius_bijections(include_degenerate_d0=False)
        mob_all, _ = generate_mobius_bijections(include_degenerate_d0=True)

        self.assertEqual(len(aff_inv), 812)
        self.assertEqual(len(pwr), 8120)
        self.assertEqual(len(mob), 22736)
        self.assertEqual(len(mob_all), 23548)

        s_aff = {bytes(row) for row in aff_inv}
        s_pwr = {bytes(row) for row in pwr}
        s_mob = {bytes(row) for row in mob}
        self.assertEqual(len(s_aff), 812)
        self.assertEqual(len(s_pwr), 8120)
        self.assertEqual(len(s_mob), 22736)

        # Strictly disjoint across all 3 families -> total 31,668 unique bijections
        self.assertEqual(len(s_aff & s_pwr), 0)
        self.assertEqual(len(s_aff & s_mob), 0)
        self.assertEqual(len(s_pwr & s_mob), 0)
        self.assertEqual(len(s_aff | s_pwr | s_mob), 31668)

        expected_perm = list(range(29))
        for sample in (aff_inv[0], pwr[0], pwr[-1], mob[0], mob[-1]):
            self.assertEqual(sorted(int(x) for x in sample), expected_perm)

    def test_p_ary_differential_fourier_dlct_and_mattson_solomon(self) -> None:
        # Linear map S(x) = 3x + 5 mod 29: degree 1, max DFT amplitude 29, delta_S 29
        lin_sbox = [(3 * x + 5) % 29 for x in range(29)]
        prof_lin = profile_z29_bijection(lin_sbox)
        self.assertEqual(prof_lin["polynomial_degree"], 1)
        self.assertTrue(prof_lin["hermite_c28_zero"])
        self.assertAlmostEqual(prof_lin["max_fourier_amplitude"], 29.0, places=5)
        self.assertEqual(prof_lin["delta_s"], 29)

        # x^3 mod 29: APN (delta_S = 2), degree 3
        x3_sbox = [pow(x, 3, 29) for x in range(29)]
        prof_x3 = profile_z29_bijection(x3_sbox)
        self.assertEqual(prof_x3["delta_s"], 2)
        self.assertEqual(prof_x3["polynomial_degree"], 3)
        self.assertTrue(prof_x3["hermite_c28_zero"])
        self.assertLess(prof_x3["max_fourier_amplitude"], 20.0)
        self.assertEqual(prof_x3["dlct_nontrivial_max_abs"], 1)

        # x^5 mod 29: delta_S = 4, degree 5 (vs x^3 delta_S = 2)
        x5_sbox = [pow(x, 5, 29) for x in range(29)]
        prof_x5 = profile_z29_bijection(x5_sbox)
        self.assertEqual(prof_x5["delta_s"], 4)
        self.assertEqual(prof_x5["polynomial_degree"], 5)
        self.assertTrue(prof_x5["hermite_c28_zero"])

        # Inverse x^{-1} mod 29 = x^{27}: APN (delta_S = 2), degree 27
        xinv_sbox = [0 if x == 0 else pow(x, 27, 29) for x in range(29)]
        prof_inv = profile_z29_bijection(xinv_sbox)
        self.assertEqual(prof_inv["delta_s"], 2)
        self.assertEqual(prof_inv["polynomial_degree"], 27)
        self.assertTrue(prof_inv["hermite_c28_zero"])

        # Polynomial reconstruction check via Mattson-Solomon coefficients
        coeffs = mattson_solomon_f29(x5_sbox)["coefficients"]
        for x in range(29):
            val = sum(c * pow(x, j, 29) for j, c in enumerate(coeffs)) % 29
            self.assertEqual(val, x5_sbox[x])

    def test_sweep_recovers_all_three_families_and_cancel(self) -> None:
        pt = _to_indices(
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "IT IS NOT AN EASY TRIP BUT FOR THOSE WHO FIND THEIR WAY HERE IT IS A NECESSARY ONE "
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE TEST THE KNOWLEDGE FIND YOUR TRUTH"
        )

        # 1. Affine-inverse map
        aff_inv, _ = generate_affine_inverse_maps()
        s_ai = aff_inv[123]
        ct_ai = [int(s_ai[p]) for p in pt]
        res_ai = sweep_nonlinear_z29(ct_ai, top_k=5)
        self.assertEqual(res_ai["n_tested_hypotheses"], 31668)
        self.assertEqual(res_ai["candidates"][0]["dec_indices"], pt)
        self.assertEqual(res_ai["candidates"][0]["family"], "affine_inverse")

        # 2. Power-affine map (with non-zero shift a != 0, k = 5)
        pwr, _ = generate_power_affine_maps()
        s_pw = pwr[1150]
        ct_pw = [int(s_pw[p]) for p in pt]
        res_pw = sweep_nonlinear_z29(ct_pw, families=("affine_inverse", "power_affine"), top_k=5)
        self.assertEqual(res_pw["n_tested_hypotheses"], 812 + 8120)
        self.assertEqual(res_pw["candidates"][0]["dec_indices"], pt)
        self.assertEqual(res_pw["candidates"][0]["family"], "power_affine")

        # 3. Non-degenerate Mobius bijection (d != 0)
        mob, _ = generate_mobius_bijections()
        s_mb = mob[5432]
        ct_mb = [int(s_mb[p]) for p in pt]
        res_mb = sweep_nonlinear_z29(ct_mb, families=("mobius",), top_k=5)
        self.assertEqual(res_mb["n_tested_hypotheses"], 22736)
        self.assertEqual(res_mb["candidates"][0]["dec_indices"], pt)
        self.assertEqual(res_mb["candidates"][0]["family"], "mobius")

        # Cooperative cancellation
        cancel = threading.Event()
        cancel.set()
        aborted = sweep_nonlinear_z29(ct_ai, cancel_event=cancel)
        self.assertTrue(aborted["cancelled"])


if __name__ == "__main__":
    unittest.main()
